/*
 *
 *    Copyright (c) 2025-2027 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

//! A Linux-specific mDNS implementation based on Avahi.
//!
//! Requires the Avahi daemon to be installed and running.

use core::future::Future;
use core::pin::pin;

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_lite::{Stream, StreamExt};

use zbus::zvariant::{ObjectPath, OwnedObjectPath};
use zbus::{Connection, Proxy};

use crate::network::mdns::{wait_daemon_restarted, DottedName, MdnsRemoteService};
use crate::network::MatterLocalService;
use crate::network::NetworkError;
use crate::utils::futures::{select, select3, Coalesce, Either, Either3};
use crate::utils::storage;
use crate::utils::timers::{Duration, Timer};
use crate::utils::zbus_proxies::avahi::entry_group::EntryGroupProxy;
use crate::utils::zbus_proxies::avahi::record_browser::RecordBrowserProxy;
use crate::utils::zbus_proxies::avahi::server2::Server2Proxy;
use crate::utils::zbus_proxies::avahi::service_browser::ServiceBrowserProxy;
use crate::MdnsResponder;
use crate::TransportHost;

/// Frees an Avahi browser (a service or a record browser) even if the future
/// that owns it is cancelled (dropped) mid-loop, or fails - otherwise the browser
/// leaks on the daemon.
///
/// The normal path calls [`BrowserGuard::free`], releasing the browser
/// asynchronously and disarming the guard. Only a cancellation or an error leaves
/// it armed, in which case `Drop` frees it with a **blocking** call. That call
/// does not wait for the reply: the other signal streams of the connection are
/// not read while it blocks, so a reply could be held up behind them (see
/// [`QueuingStream`]). (The same `block_on`-in-`Drop` idiom is used for D-Bus
/// cleanup elsewhere in the crate, e.g. the NetworkManager and wpa_supplicant
/// controllers.)
///
/// The signal streams of the browser must be dropped before it is freed, so a
/// guard is created before them.
struct BrowserGuard<'b> {
    browser: &'b Proxy<'b>,
    armed: bool,
}

impl<'b> BrowserGuard<'b> {
    fn new(browser: &'b Proxy<'b>) -> Self {
        Self {
            browser,
            armed: true,
        }
    }

    /// Free the browser asynchronously (the non-cancelled path) and disarm the
    /// blocking `Drop` fallback.
    async fn free(mut self) {
        self.armed = false;
        if let Err(e) = self.browser.call_method("Free", &()).await {
            warn!("Failed to free Avahi browser: {:?}", e);
        }
    }
}

impl Drop for BrowserGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            // Reached only if the future was cancelled or failed before `free` was called.
            let _ = futures_lite::future::block_on(self.browser.call_noreply("Free", &()));
        }
    }
}

/// A signal stream which keeps being read while other calls on its connection
/// are awaited, queueing what arrives meanwhile.
///
/// zbus stops reading a connection while one of its signal streams holds 64
/// unread messages, so a reply arriving after them is never read. A browser
/// signals all the instances it knows at once, and these can be more.
///
/// Only the items `keep` accepts are queued or returned, and at most
/// [`MAX_QUEUED_ITEMS`] of them are queued; more are dropped.
struct QueuingStream<S: Stream, K> {
    stream: S,
    keep: K,
    queued: VecDeque<S::Item>,
    /// Whether an item has been dropped, so as to warn only once
    dropped: bool,
}

impl<S, K> QueuingStream<S, K>
where
    S: Stream + Unpin,
    K: FnMut(&S::Item) -> bool,
{
    fn new(stream: S, keep: K) -> Self {
        Self {
            stream,
            keep,
            queued: VecDeque::new(),
            dropped: false,
        }
    }

    /// The next item: a queued one, or else the next one to arrive.
    async fn next(&mut self) -> Option<S::Item> {
        if let Some(item) = self.queued.pop_front() {
            return Some(item);
        }

        loop {
            let item = self.stream.next().await?;

            if (self.keep)(&item) {
                break Some(item);
            }
        }
    }

    /// Await `fut`, queueing the items which arrive meanwhile.
    async fn queue_during<F: Future>(&mut self, fut: F) -> F::Output {
        let mut fut = pin!(fut);

        loop {
            match select(&mut fut, self.stream.next()).await {
                Either::First(output) => break output,
                Either::Second(Some(item)) => {
                    if !(self.keep)(&item) {
                        continue;
                    }

                    if self.queued.len() < MAX_QUEUED_ITEMS {
                        self.queued.push_back(item);
                    } else if !self.dropped {
                        self.dropped = true;
                        warn!("Too many Avahi browse results to queue: dropping those beyond {MAX_QUEUED_ITEMS}");
                    }
                }
                Either::Second(None) => break fut.await,
            }
        }
    }
}

/// Avahi constant for "any interface"
const AVAHI_IF_UNSPEC: i32 = -1;
/// Avahi constant for "any protocol" (IPv4 or IPv6)
const AVAHI_PROTO_UNSPEC: i32 = -1;

/// The `IN` DNS class.
const DNS_CLASS_IN: u16 = 1;
/// The `A` DNS record type.
const DNS_TYPE_A: u16 = 1;
/// The `AAAA` DNS record type.
const DNS_TYPE_AAAA: u16 = 28;

/// Upper bound (ms) on reading a host's addresses from Avahi's cache, in case
/// the daemon never signals the end of it.
const HOST_ADDRS_TIMEOUT_MS: u64 = 500;

/// Interval (ms) at which a running browse re-checks whether it is still in
/// flight (first match consumed, or caller timed out / dropped).
const BROWSE_POLL_INTERVAL_MS: u64 = 250;

/// The most browse results a [`QueuingStream`] queues.
const MAX_QUEUED_ITEMS: usize = 64;

/// An mDNS implementation for Matter utilizing the Avahi daemon over DBus.
pub struct AvahiMdns {
    services: HashMap<MatterLocalService, OwnedObjectPath>,
    connection: Connection,
}

impl AvahiMdns {
    /// Create a new instance of the Avahi mDNS implementation.
    ///
    /// Do not share `connection` with another instance: Avahi reuses the paths of the entry
    /// groups after a restart, so one instance could free those of the other.
    pub fn new(connection: Connection) -> Self {
        Self {
            services: HashMap::new(),
            connection,
        }
    }

    /// Run the mDNS responder + querier.
    ///
    /// # Arguments
    /// - `matter`: A reference to the Matter instance to get mDNS services from.
    pub async fn run(&mut self, node: &dyn TransportHost) -> Result<(), NetworkError> {
        let connection = self.connection.clone();

        let responder = node.transport().mdns_responder();
        // Boxed, as these futures are large, and the caller might keep this one in a
        // fixed-size arena
        let mut respond = Box::pin(self.run_respond(node));
        let mut resolve = Box::pin(Self::run_resolve(node, &responder, &connection));
        let mut browse = Box::pin(Self::run_browse(node, &responder, &connection));

        select3(&mut respond, &mut resolve, &mut browse)
            .coalesce()
            .await
    }

    /// Publish the local Matter services and keep them in sync with the stack.
    async fn run_respond(&mut self, node: &dyn TransportHost) -> Result<(), NetworkError> {
        let avahi = Server2Proxy::new(&self.connection).await?;

        // Follow the daemon before registering anything, so that no restart is missed
        let mut owner_changed = avahi.inner().receive_owner_changed().await?;

        info!("Avahi API version: {}", avahi.get_apiversion().await?);

        // The daemon might have restarted since a previous run
        self.forget_services().await;

        loop {
            let mut services = HashSet::new();
            node.mdns_services(&mut |service| {
                services.insert(service);

                Ok(())
            })?;

            info!("mDNS services changed, updating...");

            self.update_services(node, &services).await?;

            info!("mDNS services updated");

            let changed = node.transport().wait_mdns();
            let restarted = wait_daemon_restarted(&mut owner_changed);

            if let Either::Second(()) = select(changed, restarted).await {
                info!("Avahi daemon restarted, registering the mDNS services again");

                // Some may have been registered with the new daemon already
                self.forget_services().await;
            }
        }
    }

    /// Service operational-resolve requests via Avahi over DBus.
    ///
    /// This uses a **live `ServiceBrowser`** on the operational service type
    /// (`_matter._tcp`) and only resolves the target once the browser reports the
    /// matching instance appearing — rather than polling Avahi's `ResolveService`
    /// on the target's name.
    ///
    /// That distinction matters a great deal in practice. `ResolveService` on an
    /// instance that does not exist *yet* blocks for Avahi's full resolve timeout
    /// (~5 s) before failing, and does not aggressively re-query afterwards — so
    /// polling it while waiting for a device to come up wastes ~5 s per attempt
    /// and can lag many tens of seconds behind the record actually being
    /// published. This is exactly the situation for a device that has just been
    /// told to join Thread: its operational `_matter._tcp` record appears (via the
    /// Border Router's SRP advertising proxy) a fraction of a second after it
    /// attaches, and a browser fires `ItemNew` for it essentially immediately,
    /// whereas name-resolve polling would only notice it much later. Once the
    /// instance exists, resolving it is near-instant.
    async fn run_resolve(
        node: &dyn TransportHost,
        responder: &MdnsResponder<'_>,
        connection: &Connection,
    ) -> Result<(), NetworkError> {
        loop {
            let service = responder.wait_resolve_request().await;

            // The label we're looking for (e.g. `<compressed-fabric>-<node-id>`),
            // and the full instance name to deposit under.
            let mut name_buf: storage::String<128> = storage::String::new();
            service.instance_name(&mut name_buf);
            let target_label = name_buf
                .split('.')
                .next()
                .unwrap_or(name_buf.as_str())
                .to_string();
            let service_type = service.service_type();

            let avahi = Server2Proxy::new(connection).await?;

            // A live browser on the operational service type. `ItemNew` fires as
            // soon as Avahi sees the record on the wire.
            let browser_path = avahi
                .service_browser_prepare(AVAHI_IF_UNSPEC, AVAHI_PROTO_UNSPEC, service_type, "", 0)
                .await?;
            let browser = ServiceBrowserProxy::builder(connection)
                .path(browser_path)?
                .build()
                .await?;

            // Frees the browser on errors and cancellation too (see `BrowserGuard`).
            let guard = BrowserGuard::new(browser.inner());

            // Only the instance we're waiting for.
            let mut items = QueuingStream::new(browser.receive_item_new().await?, |signal| {
                signal
                    .args()
                    .is_ok_and(|args| args.name.eq_ignore_ascii_case(&target_label))
            });
            items.queue_during(browser.start()).await?;

            while node.transport().mdns_resolve_in_flight() {
                let tick = Timer::after(Duration::from_millis(BROWSE_POLL_INTERVAL_MS));

                let signal = match select(items.next(), tick).await {
                    Either::First(Some(signal)) => signal,
                    Either::First(None) => break, // browser stream ended
                    Either::Second(_) => continue, // re-check in-flight
                };

                let Ok(args) = signal.args() else { continue };

                // The instance exists now, so this resolve is near-instant.
                let Some(mut resolved) = items
                    .queue_during(resolve_browsed(
                        &avahi,
                        args.interface,
                        args.protocol,
                        args.name,
                        args.type_,
                        args.domain,
                    ))
                    .await
                else {
                    continue;
                };

                // All of the peer's addresses, so the transport can rank them.
                items
                    .queue_during(resolved.add_cached_host_addrs(connection, &avahi))
                    .await;

                debug!("Avahi resolved {}: {:?}", name_buf, resolved.ips);

                let txt_pairs = txt_pairs(&resolved.txt);
                // Deposit under the full requested instance name (the transport
                // matches on it). `name` from the browser is the bare label.
                node.transport().try_deposit_mdns_resolve(
                    &MdnsRemoteService {
                        instance_name: DottedName(name_buf.as_str()),
                        port: Some(resolved.port),
                        addrs: resolved.ips.iter().copied(),
                        txt: txt_pairs.iter().copied(),
                        scope_id: resolved.scope_id(),
                    },
                    // The Avahi daemon owns the host A/AAAA records; this backend never
                    // sees the local interface addresses.
                    &[],
                );
            }

            // Unread items could hold up the reply to `Free`
            drop(items);
            guard.free().await;
        }
    }

    /// Service commissionable-browse requests via Avahi over DBus.
    ///
    /// The filter's most-selective subtype narrows the wire query; each
    /// discovered service is resolved and deposited (the full filter + exclude
    /// checks happen in the deposit). Avahi is async over DBus, so this
    /// interleaves naturally with the Matter transport. Polls the in-flight flag
    /// so it stops as soon as the first match is consumed or the caller gives up.
    async fn run_browse(
        node: &dyn TransportHost,
        responder: &MdnsResponder<'_>,
        connection: &Connection,
    ) -> Result<(), NetworkError> {
        loop {
            let query = responder.wait_browse_request().await;

            let mut service_type: storage::String<64> = storage::String::new();
            query.service_type(&mut service_type, false);

            let avahi = Server2Proxy::new(connection).await?;
            let browser_path = avahi
                .service_browser_prepare(AVAHI_IF_UNSPEC, AVAHI_PROTO_UNSPEC, &service_type, "", 0)
                .await?;
            let browser = ServiceBrowserProxy::builder(connection)
                .path(browser_path)?
                .build()
                .await?;

            // Frees the browser on errors and cancellation too (see `BrowserGuard`).
            let guard = BrowserGuard::new(browser.inner());

            let mut items = QueuingStream::new(browser.receive_item_new().await?, |_| true);
            items.queue_during(browser.start()).await?;

            while node.transport().mdns_browse_in_flight() {
                let tick = Timer::after(Duration::from_millis(BROWSE_POLL_INTERVAL_MS));

                let signal = match select(items.next(), tick).await {
                    Either::First(Some(signal)) => signal,
                    Either::First(None) => break, // browser stream ended
                    Either::Second(_) => continue, // re-check in-flight
                };

                let Ok(args) = signal.args() else { continue };

                if !query.needs_resolve() {
                    node.transport()
                        .try_deposit_mdns_browse(&MdnsRemoteService {
                            instance_name: DottedName(args.name),
                            port: None,
                            addrs: core::iter::empty::<IpAddr>(),
                            txt: core::iter::empty::<(&str, &str)>(),
                            scope_id: 0,
                        });
                    continue;
                }

                // A browse matches on the TXT records; the addresses come from a
                // later resolve.
                let Some(resolved) = items
                    .queue_during(resolve_browsed(
                        &avahi,
                        args.interface,
                        args.protocol,
                        args.name,
                        args.type_,
                        args.domain,
                    ))
                    .await
                else {
                    continue;
                };

                let txt_pairs = txt_pairs(&resolved.txt);
                node.transport()
                    .try_deposit_mdns_browse(&MdnsRemoteService {
                        instance_name: DottedName(&resolved.name),
                        port: Some(resolved.port),
                        addrs: resolved.ips.iter().copied(),
                        txt: txt_pairs.iter().copied(),
                        scope_id: resolved.scope_id(),
                    });
            }

            // Unread items could hold up the reply to `Free`
            drop(items);
            guard.free().await;
        }
    }

    async fn update_services(
        &mut self,
        node: &dyn TransportHost,
        services: &HashSet<MatterLocalService>,
    ) -> Result<(), NetworkError> {
        for service in services {
            if !self.services.contains_key(service) {
                info!("Registering mDNS service: {:?}", service);
                let path = self.register(node, service).await?;
                self.services.insert(service.clone(), path);
            }
        }

        loop {
            let removed = self
                .services
                .iter()
                .find(|(service, _)| !services.contains(service));

            if let Some((service, path)) = removed {
                info!("Deregistering mDNS service: {:?}", service);
                if let Err(e) = self.deregister(path.as_ref()).await {
                    // E.g. gone already, as the daemon has restarted
                    warn!("mDNS service {:?} not deregistered: {:?}", service, e);
                }
                self.services.remove(&service.clone());
            } else {
                break;
            }
        }

        Ok(())
    }

    /// Free the entry groups of all services, so that these are registered again.
    async fn forget_services(&mut self) {
        for (service, path) in core::mem::take(&mut self.services) {
            if let Err(e) = self.deregister(path.as_ref()).await {
                debug!(
                    "Entry group of mDNS service {:?} not freed: {:?}",
                    service, e
                );
            }
        }
    }

    async fn register(
        &mut self,
        node: &dyn TransportHost,
        service: &MatterLocalService,
    ) -> Result<OwnedObjectPath, NetworkError> {
        // Scratch buffer for expanding `MatterLocalService` into a `MdnsLocalService` view —
        // the strings (name, subtypes, TXT values) are formatted into this buffer.
        let mut buf = [0u8; 512];
        let (service, _) = service.service(node, &mut buf)?;

        let avahi = Server2Proxy::new(&self.connection).await?;

        let path = avahi.entry_group_new().await?;

        let group = EntryGroupProxy::builder(&self.connection)
            .path(path.clone())?
            .build()
            .await?;

        let mut txt_buf = Vec::new();

        let offsets = service
            .txt_kvs
            .clone()
            .map(|(k, v)| {
                let start = txt_buf.len();

                if v.is_empty() {
                    txt_buf.extend_from_slice(k.as_bytes());
                } else {
                    write_unwrap!(&mut txt_buf, "{}={}", k, v);
                }

                txt_buf.len() - start
            })
            .collect::<Vec<_>>();

        let mut txt_slice = txt_buf.as_slice();
        let mut txt = Vec::new();

        for offset in offsets {
            let (entry, next_slice) = txt_slice.split_at(offset);

            txt.push(entry);

            txt_slice = next_slice;
        }

        group
            .add_service(
                AVAHI_IF_UNSPEC,
                AVAHI_PROTO_UNSPEC,
                0,
                service.name,
                service.service_protocol,
                "",
                "",
                service.port,
                &txt,
            )
            .await?;

        for subtype in service.service_subtypes.clone() {
            // Unclear why, but Avahi wants this very special
            // way of formatting service subtypes
            let avahi_subtype = format!("{}._sub.{}", subtype, service.service_protocol);

            group
                .add_service_subtype(
                    AVAHI_IF_UNSPEC,
                    AVAHI_PROTO_UNSPEC,
                    0,
                    service.name,
                    service.service_protocol,
                    "",
                    &avahi_subtype,
                )
                .await?;
        }

        group.commit().await?;

        Ok(path)
    }

    async fn deregister(&self, path: ObjectPath<'_>) -> Result<(), NetworkError> {
        let group = EntryGroupProxy::builder(&self.connection)
            .path(path)?
            .build()
            .await?;

        group.free().await?;

        Ok(())
    }
}

/// A browsed instance, resolved by [`resolve_browsed`].
struct ResolvedService {
    name: String,
    /// The SRV target host.
    host: String,
    /// The interface the instance was resolved on.
    interface: i32,
    ips: Vec<IpAddr>,
    port: u16,
    txt: Vec<Vec<u8>>,
}

impl ResolvedService {
    /// The IPv6 scope id for a link-local address among `ips`, else `0`.
    fn scope_id(&self) -> u32 {
        if self.interface > 0 && self.ips.iter().any(is_link_local_v6) {
            self.interface as u32
        } else {
            0
        }
    }

    /// Add every address Avahi has cached for the host to `ips`.
    ///
    /// `ResolveService` returns one address, and for a dual-stack peer that is
    /// often the IPv4 one. The host's A/AAAA records came with its SRV record, so
    /// they are cached by now: reading just the cache gets all of them without
    /// waiting, also when the host lacks a family.
    async fn add_cached_host_addrs(&mut self, connection: &Connection, avahi: &Server2Proxy<'_>) {
        for type_ in [DNS_TYPE_AAAA, DNS_TYPE_A] {
            if let Err(e) = self.add_cached_records(connection, avahi, type_).await {
                debug!("Avahi record browse for {} failed: {:?}", self.host, e);
            }
        }
    }

    /// Add the addresses of the host's cached `type_` (A or AAAA) records.
    async fn add_cached_records(
        &mut self,
        connection: &Connection,
        avahi: &Server2Proxy<'_>,
        type_: u16,
    ) -> Result<(), NetworkError> {
        let browser_path = avahi
            .record_browser_prepare(
                self.interface,
                AVAHI_PROTO_UNSPEC,
                &self.host,
                DNS_CLASS_IN,
                type_,
                0,
            )
            .await?;
        let browser = RecordBrowserProxy::builder(connection)
            .path(browser_path)?
            .build()
            .await?;

        // Frees the browser on errors and cancellation too (see `BrowserGuard`).
        let guard = BrowserGuard::new(browser.inner());

        let mut item_new_stream = browser.receive_item_new().await?;
        let mut cache_exhausted_stream = browser.receive_cache_exhausted().await?;
        let mut failure_stream = browser.receive_failure().await?;
        browser.start().await?;

        let mut timer = pin!(Timer::after(Duration::from_millis(HOST_ADDRS_TIMEOUT_MS)));

        loop {
            // Items go first: the cached ones are signalled before
            // `CacheExhausted`, so they are all queued once it is.
            let item = pin!(item_new_stream.next());
            let end = pin!(select(cache_exhausted_stream.next(), failure_stream.next()));

            let Either3::First(Some(signal)) = select3(item, end, &mut timer).await else {
                break;
            };

            let Ok(args) = signal.args() else { continue };

            let ip = if let Ok(octets) = <[u8; 16]>::try_from(args.rdata.as_slice()) {
                IpAddr::V6(Ipv6Addr::from(octets))
            } else if let Ok(octets) = <[u8; 4]>::try_from(args.rdata.as_slice()) {
                IpAddr::V4(Ipv4Addr::from(octets))
            } else {
                continue;
            };

            if !self.ips.contains(&ip) {
                self.ips.push(ip);
            }
        }

        // Unread signals could hold up the reply to `Free`
        drop((item_new_stream, cache_exhausted_stream, failure_stream));
        guard.free().await;

        Ok(())
    }
}

/// Parse Avahi TXT entries (`key=value` / bare `key` byte strings) into borrowed
/// `(key, value)` pairs.
fn txt_pairs(txt: &[Vec<u8>]) -> Vec<(&str, &str)> {
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for entry in txt {
        if let Ok(s) = core::str::from_utf8(entry) {
            match s.find('=') {
                Some(eq) => pairs.push((&s[..eq], &s[eq + 1..])),
                None => pairs.push((s, "")),
            }
        }
    }
    pairs
}

/// Resolve a *browsed* instance (identified by the browser's
/// `name`/`type_`/`domain`).
///
/// One `ResolveService` with `aprotocol = AVAHI_PROTO_UNSPEC`, rather than one
/// per address family: a family the instance lacks would block for Avahi's ~5 s
/// resolve timeout (a Thread device has no IPv4). It yields a single address;
/// see [`ResolvedService::add_cached_host_addrs`] for the rest.
async fn resolve_browsed(
    avahi: &Server2Proxy<'_>,
    interface: i32,
    protocol: i32,
    name: &str,
    type_: &str,
    domain: &str,
) -> Option<ResolvedService> {
    match avahi
        .resolve_service(
            interface,
            protocol,
            name,
            type_,
            domain,
            AVAHI_PROTO_UNSPEC,
            0,
        )
        .await
    {
        Ok((iface, _proto, rname, _type, _domain, host, _ap, address, port, txt, _fl)) => {
            match address.parse::<IpAddr>() {
                Ok(ip) => Some(ResolvedService {
                    name: rname,
                    host,
                    interface: iface,
                    ips: vec![ip],
                    port,
                    txt,
                }),
                Err(_) => {
                    warn!("Could not parse IP address: {address}");
                    None
                }
            }
        }
        Err(e) => {
            debug!("Avahi resolve (browsed) failed: {e:?}");
            None
        }
    }
}

/// `true` for a unicast link-local IPv6 address (`fe80::/10`) — the only kind
/// that needs an interface scope id to be routable.
fn is_link_local_v6(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}
