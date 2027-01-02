/*
 *
 *    Copyright (c) 2027 Project CHIP Authors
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

//! A driver for [`Paftp`] which uses the D-Bus API of `wpa-supplicant`.
//!
//! It needs a `wpa-supplicant` which is built with `CONFIG_NAN_USD`, and a Wi-Fi interface
//! that supports it. NetworkManager has no such API. As it runs `wpa-supplicant` itself
//! though, unless it is set up to use another daemon, this driver should work next to it.
//!
//! - A commissionee calls [`run_publisher`]
//! - A commissioner calls [`Subscription::new`] with what it knows of the device, and then
//!   [`Subscription::run`]. To only list the devices around, it calls [`scan`].
//!
//! `wpa-supplicant` answers all commissioners, whichever device they look for. The device
//! then ignores the others for [`PAUSE_SECS`], during which they do not find it. To be
//! available sooner, [`run_publisher`] publishes the device again when it is not the one
//! that the commissioner looks for, when no session starts, and when the session ends.

use std::collections::HashMap;

use futures_lite::StreamExt;

use zbus::proxy::CacheProperties;
use zbus::zvariant::Value;
use zbus::Connection;

use crate::network::btp::AdvData;
use crate::network::mdns::CommissionableFilter;
use crate::network::{NetworkError, NetworkErrorCode, PafAddr};
use crate::utils::futures::{select, select3, Coalesce, Either};
use crate::utils::sync::blocking::Mutex;
use crate::utils::timers::{Duration, Instant, Timer};
use crate::utils::zbus_proxies::wpa_supp::interface::{
    InterfaceProxy, NANDiscoveryResultStream, NANReceiveStream,
};
use crate::utils::zbus_proxies::wpa_supp::wpa_supplicant::WPASupplicantProxy;

use super::{Paftp, MAX_PAFTP_SEGMENT_SIZE};

/// The frequency, in MHz, on which devices are discovered by default: channel 6.
pub const DEFAULT_FREQ: u16 = 2437;

/// The name of the service of the commissionable devices.
const SERVICE_NAME: &str = "_matterc._udp";
/// The service protocol type of Matter, as per the Wi-Fi Aware specification.
const SERVICE_PROTO_MATTER: u32 = 3;

/// How long a service stays published, or subscribed to for a session: one hour, for the
/// commissioning window and a session, as a session ends with its service.
///
/// It is cancelled once it is no longer needed. Not longer, as if the process dies before that,
/// commissioners still find the device, and the service takes a slot of wpa-supplicant.
const SERVICE_TTL_SECS: u16 = 60 * 60;

/// How long to wait before publishing a device again.
const REPUBLISH_DELAY_MS: u64 = 500;

/// For how long a device that a commissioner found ignores the others, unless it is
/// published again.
pub const PAUSE_SECS: u16 = 60;

/// How long a commissioner which found the device has to start a session, before the device
/// is published again for the others.
const SESSION_START_SECS: u64 = if cfg!(test) { 1 } else { 10 };

/// How often to check whether the session ended.
const SESSION_CHECK_SECS: u64 = 1;

/// How long to wait before using wpa-supplicant again after it restarted or failed.
const RETRY_DELAY_SECS: u64 = 1;

/// How long to wait for a device to confirm that it selected us, when it does not do so.
const CONFIRM_MS: u64 = 1000;

/// The channels on which a device is published.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Channels<'a> {
    /// The frequency of the main channel, in MHz
    pub freq: u16,
    /// The frequencies of the other channels, in MHz
    pub others: &'a [u16],
}

impl Default for Channels<'_> {
    fn default() -> Self {
        Self {
            freq: DEFAULT_FREQ,
            others: &[],
        }
    }
}

/// Publish this device as commissionable, and serve the sessions of the commissioners with
/// `paftp`.
///
/// Returns an error if the device cannot be published in the first place, or when the D-Bus
/// connection is closed. Afterwards, e.g. if wpa-supplicant restarts, the device is published
/// again as soon as possible. The device is no longer published once the future is dropped.
///
/// # Arguments
/// - `connection`: The connection to the D-Bus system bus
/// - `ifname`: The name of the Wi-Fi interface
/// - `channels`: The channels to publish the device on
/// - `adv_data`: What to publish about the device
/// - `paftp`: The PAFTP instance to drive
pub async fn run_publisher(
    connection: &Connection,
    ifname: &str,
    channels: Channels<'_>,
    adv_data: &AdvData,
    paftp: &Paftp,
) -> Result<(), NetworkError> {
    // Follow the daemon before using it, so that no restart is missed
    let supplicant = WPASupplicantProxy::new(connection).await?;
    let mut owner_changed = supplicant.inner().receive_owner_changed().await?;

    let published = Mutex::new(false);
    let mut started = false;

    loop {
        let result = select(
            publish(connection, ifname, channels, adv_data, paftp, &published),
            owner_changed.next(),
        )
        .await;

        paftp.reset();

        let was_published = published.lock(core::mem::take);
        started |= was_published;

        match result {
            Either::First(Err(err)) if !started || connection.is_closed() => break Err(err),
            Either::First(Err(err)) if was_published => {
                warn!("Cannot publish over Wi-Fi PAF, trying again: {:?}", err)
            }
            // Once is enough
            Either::First(Err(err)) => debug!("Still cannot publish over Wi-Fi PAF: {:?}", err),
            Either::First(Ok(())) => (),
            Either::Second(Some(_)) => {
                info!("wpa-supplicant stopped or restarted, publishing over Wi-Fi PAF again")
            }
            Either::Second(None) => break Err(NetworkErrorCode::Platform.into()),
        }

        Timer::after_secs(RETRY_DELAY_SECS).await;
    }
}

/// Publish this device until wpa-supplicant fails, and set `published` once it is.
async fn publish(
    connection: &Connection,
    ifname: &str,
    channels: Channels<'_>,
    adv_data: &AdvData,
    paftp: &Paftp,
    published: &Mutex<bool>,
) -> Result<(), NetworkError> {
    let interface = interface(connection, ifname).await?;

    // Before publishing, so as not to miss any
    let mut received = interface.receive_nan_receive().await?;
    let mut replied = interface.receive_nan_replied().await?;
    let mut terminated = interface.receive_nan_publish_terminated().await?;

    loop {
        // The sessions do not outlive the publication, as its ID is a part of their address
        paftp.reset();

        let service = Service::publish(&interface, channels, adv_data).await?;

        if published.lock(|published| core::mem::replace(published, true)) {
            debug!("Published again over Wi-Fi PAF, ID {}", service.id);
        } else {
            info!(
                "Publishing the Matter service over Wi-Fi PAF on {}, ID {}",
                ifname, service.id
            );
        }

        // When a commissioner found the device, which ignores the others since then
        let found_at = Mutex::new(None);
        let on_found = || {
            found_at.lock(|found_at| {
                found_at.get_or_insert_with(Instant::now);
            })
        };

        let ended = async {
            loop {
                let signal = terminated.next().await.ok_or(NetworkErrorCode::Platform)?;
                let args = signal.args()?;

                if args.publish_id == service.id {
                    info!("The Wi-Fi PAF publication ended: {}", args.reason);

                    break Ok(());
                }
            }
        };

        let looked_for_another = async {
            loop {
                let signal = replied.next().await.ok_or(NetworkErrorCode::Platform)?;
                let args = signal.args()?;

                if get_u32(&args.args, "publish_id") != Some(service.id) {
                    continue;
                }

                let wanted =
                    get_info(&args.args).and_then(|info| AdvData::parse_paf_service_info(&info));

                if wanted.is_some_and(|wanted| wanted.discriminator() != adv_data.discriminator())
                    && !paftp.has_session()
                {
                    debug!("A commissioner looks for another device over Wi-Fi PAF");

                    break Ok(());
                }

                on_found();
            }
        };

        select3(
            select(ended, looked_for_another).coalesce(),
            process_incoming(&mut received, service.id, paftp, on_found),
            select(
                async {
                    if let Err(err) = process_outgoing(&interface, paftp).await {
                        warn!("PAFTP: closing the session, cannot send: {:?}", err);
                    }

                    Ok(())
                },
                async {
                    wait_session_ended(paftp, &found_at).await;

                    Ok(())
                },
            )
            .coalesce(),
        )
        .coalesce()
        .await?;

        // The commissioners which look for another device keep asking, so leave them some time.
        // This is also for when wpa-supplicant ends the publication at once each time.
        Timer::after_millis(REPUBLISH_DELAY_MS).await;
    }
}

/// Wait until the session of the publisher ends, or until the commissioner which found the
/// device is late to start one.
async fn wait_session_ended(paftp: &Paftp, found_at: &Mutex<Option<Instant>>) {
    let mut had_session = false;

    loop {
        Timer::after_secs(SESSION_CHECK_SECS).await;

        if paftp.timeout() {
            warn!("PAFTP: closing the session, the peer does not answer");
            break;
        }

        let has_session = paftp.has_session();

        if had_session && !has_session {
            debug!("PAFTP: the session ended");
            break;
        }

        let late = found_at
            .lock(|found_at| *found_at)
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(SESSION_START_SECS));

        if !has_session && late {
            debug!("PAFTP: no session was started by who found this device");
            break;
        }

        had_session = has_session;
    }
}

/// Look for commissionable devices, and report each one which matches `filter` to `on_found`,
/// possibly several times.
///
/// Returns the first value that `on_found` returns, or `NotFound` if there is none
/// before the timeout.
///
/// A device which is found, even if it does not match, then ignores new subscriptions for up
/// to [`PAUSE_SECS`]. So, do not call this to start a session: [`Subscription::new`] takes a
/// filter too, and keeps the same subscription.
///
/// # Arguments
/// - `connection`: The connection to the D-Bus system bus
/// - `ifname`: The name of the Wi-Fi interface
/// - `freq`: The frequency of the channel to look on, in MHz. Usually [`DEFAULT_FREQ`].
/// - `filter`: Which devices to report
/// - `timeout_secs`: How long to look for
/// - `on_found`: Called with each device
pub async fn scan<F, R>(
    connection: &Connection,
    ifname: &str,
    freq: u16,
    filter: &CommissionableFilter,
    timeout_secs: u16,
    mut on_found: F,
) -> Result<R, NetworkError>
where
    F: FnMut(&AdvData) -> Option<R>,
{
    let interface = interface(connection, ifname).await?;

    let mut discovered = interface.receive_nan_discovery_result().await?;

    let service = Service::subscribe_passive(&interface, freq, timeout_secs).await?;

    discover(&service, &mut discovered, timeout_secs, |_, adv_data| {
        if adv_data.matches(filter) {
            on_found(adv_data)
        } else {
            None
        }
    })
    .await
}

/// A commissionable device which we discovered, and can start a session with.
///
/// Dropping it ends the session.
pub struct Subscription<'a> {
    service: Service<'a>,
    received: NANReceiveStream,
    peer: PafAddr,
}

impl<'a> Subscription<'a> {
    /// Look for a device which matches `filter`, to start a session with it.
    ///
    /// Returns `NotFound` if there is none before the timeout. As a device that
    /// another commissioner found ignores us for up to [`PAUSE_SECS`], the timeout should be
    /// longer than that.
    ///
    /// # Arguments
    /// - `connection`: The connection to the D-Bus system bus
    /// - `ifname`: The name of the Wi-Fi interface
    /// - `freq`: The frequency of the channel to look on, in MHz. Usually [`DEFAULT_FREQ`].
    /// - `filter`: Which device to look for. If possible, with the complete discriminator: the
    ///   other devices then know that we do not look for them. Besides, a device that uses the
    ///   C++ SDK only answers when its complete discriminator is in the Subscribe message. So,
    ///   it is not found with only a short discriminator, e.g. from a manual pairing code.
    /// - `timeout_secs`: How long to look for
    pub async fn new(
        connection: &'a Connection,
        ifname: &str,
        freq: u16,
        filter: &CommissionableFilter,
        timeout_secs: u16,
    ) -> Result<Self, NetworkError> {
        let interface = interface(connection, ifname).await?;

        // Before subscribing, so as not to miss any
        let received = interface.receive_nan_receive().await?;

        let mut discovered = interface.receive_nan_discovery_result().await?;

        // The subscription also has to last for the session that follows
        let ttl_secs = SERVICE_TTL_SECS;
        let service = match filter.discriminator {
            Some(discriminator) => {
                Service::subscribe(&interface, freq, discriminator, ttl_secs).await?
            }
            None => Service::subscribe_passive(&interface, freq, ttl_secs).await?,
        };

        let candidate: Mutex<Option<(PafAddr, Instant)>> = Mutex::new(None);

        // All commissioners receive the first announcement of a device, but it only selects one.
        // It then answers each of our requests, if it is us. Otherwise, it gets another ID once
        // it is available again.
        let found = discover(&service, &mut discovered, timeout_secs, |peer, adv_data| {
            if !adv_data.matches(filter) {
                return None;
            }

            candidate.lock(|candidate| match candidate {
                Some((known, _)) if *known == peer => Some(peer),
                // Stay with the first device
                Some((known, _)) if known.mac != peer.mac => None,
                _ => {
                    *candidate = Some((peer, Instant::now()));
                    None
                }
            })
        });

        let unconfirmed = async {
            loop {
                Timer::after_millis(CONFIRM_MS / 10).await;

                if let Some((peer, at)) = candidate.lock(|candidate| *candidate) {
                    if at.elapsed() >= Duration::from_millis(CONFIRM_MS) {
                        break Ok(peer);
                    }
                }
            }
        };

        let peer = select(found, unconfirmed).coalesce().await?;

        info!("Found the device {} over Wi-Fi PAF", peer);

        Ok(Self {
            service,
            received,
            peer,
        })
    }

    /// The address of the device, to send it messages.
    pub const fn peer(&self) -> PafAddr {
        self.peer
    }

    /// Start a session with the device, and serve it with `paftp`.
    ///
    /// Returns only on errors, including `NotFound` when the device does not answer.
    ///
    /// To try again, look for the device again: it would take another session with the same
    /// address for a duplicate.
    pub async fn run(mut self, paftp: &Paftp) -> Result<(), NetworkError> {
        let interface = self.service.interface.clone();
        let mut terminated = interface.receive_nan_subscribe_terminated().await?;
        let mut owner_changed = interface.inner().receive_owner_changed().await?;
        let id = self.service.id;

        paftp.connect(self.peer);

        let ended = async {
            loop {
                let signal = terminated.next().await.ok_or(NetworkErrorCode::Platform)?;
                let args = signal.args()?;

                if args.subscribe_id == id {
                    warn!("The Wi-Fi PAF subscription ended: {}", args.reason);

                    break Err(NetworkErrorCode::Platform.into());
                }
            }
        };

        let stopped = async {
            owner_changed.next().await;

            warn!("wpa-supplicant stopped or restarted");

            Err(NetworkErrorCode::Platform.into())
        };

        let result = select3(
            select(ended, stopped).coalesce(),
            process_incoming(&mut self.received, id, paftp, || ()),
            select(process_outgoing(&interface, paftp), async {
                paftp.wait_timeout().await;

                warn!("PAFTP: the device does not answer");

                Err(NetworkErrorCode::NotFound.into())
            })
            .coalesce(),
        )
        .coalesce()
        .await;

        paftp.reset();

        result
    }
}

/// A service which is published or subscribed to, until it is dropped.
struct Service<'a> {
    interface: InterfaceProxy<'a>,
    id: u32,
    cancel_method: &'static str,
}

impl<'a> Service<'a> {
    async fn publish(
        interface: &InterfaceProxy<'a>,
        channels: Channels<'_>,
        adv_data: &AdvData,
    ) -> Result<Self, NetworkError> {
        let mut args = service_args(channels.freq, SERVICE_TTL_SECS, Some(adv_data));

        if !channels.others.is_empty() {
            args.insert("freq_list", channels.others.to_vec().into());
        }

        let id = interface.nan_publish(by_ref(&args)).await?;

        Ok(Self {
            interface: interface.clone(),
            id,
            cancel_method: "NANCancelPublish",
        })
    }

    /// Look for the device with this discriminator, to start a session with it.
    async fn subscribe(
        interface: &InterfaceProxy<'a>,
        freq: u16,
        discriminator: u16,
        ttl_secs: u16,
    ) -> Result<Self, NetworkError> {
        let adv_data = AdvData::for_discriminator(discriminator);

        let mut args = service_args(freq, ttl_secs, Some(&adv_data));
        args.insert("active", true.into());

        let id = interface.nan_subscribe(by_ref(&args)).await?;

        Ok(Self::subscribed(interface, id))
    }

    /// Look for all devices, without starting a session.
    async fn subscribe_passive(
        interface: &InterfaceProxy<'a>,
        freq: u16,
        ttl_secs: u16,
    ) -> Result<Self, NetworkError> {
        let mut args = service_args(freq, ttl_secs, None);
        args.insert("active", false.into());

        let id = interface.nan_subscribe(by_ref(&args)).await?;

        Ok(Self::subscribed(interface, id))
    }

    fn subscribed(interface: &InterfaceProxy<'a>, id: u32) -> Self {
        Self {
            interface: interface.clone(),
            id,
            cancel_method: "NANCancelSubscribe",
        }
    }
}

impl Drop for Service<'_> {
    fn drop(&mut self) {
        // Does not wait for an answer, so this does not block for long
        let result = futures_lite::future::block_on(
            self.interface
                .inner()
                .call_noreply(self.cancel_method, &self.id),
        );

        if let Err(err) = result {
            warn!("{} of ID {} failed: {}", self.cancel_method, self.id, err);
        }
    }
}

/// The arguments that publishing and subscribing have in common.
fn service_args(
    freq: u16,
    ttl_secs: u16,
    adv_data: Option<&AdvData>,
) -> HashMap<&'static str, Value<'static>> {
    let mut args: HashMap<_, Value<'static>> = HashMap::from([
        ("srv_name", SERVICE_NAME.into()),
        ("srv_proto_type", (SERVICE_PROTO_MATTER as u8).into()),
        ("ttl", ttl_secs.into()),
        ("freq", freq.into()),
    ]);

    if let Some(adv_data) = adv_data {
        args.insert("ssi", adv_data.paf_service_info().to_vec().into());
    }

    args
}

fn by_ref<'a>(args: &'a HashMap<&'a str, Value<'a>>) -> HashMap<&'a str, &'a Value<'a>> {
    args.iter().map(|(key, value)| (*key, value)).collect()
}

/// The proxy for a Wi-Fi interface.
async fn interface<'a>(
    connection: &'a Connection,
    ifname: &str,
) -> Result<InterfaceProxy<'a>, NetworkError> {
    let path = WPASupplicantProxy::new(connection)
        .await?
        .get_interface(ifname)
        .await?;

    Ok(InterfaceProxy::builder(connection)
        .path(path)?
        .cache_properties(CacheProperties::No)
        .build()
        .await?)
}

/// Report each device discovered with this subscription to `on_found`, until it returns a
/// value.
async fn discover<F, R>(
    service: &Service<'_>,
    discovered: &mut NANDiscoveryResultStream,
    timeout_secs: u16,
    mut on_found: F,
) -> Result<R, NetworkError>
where
    F: FnMut(PafAddr, &AdvData) -> Option<R>,
{
    debug!("Looking for Matter devices over Wi-Fi PAF");

    let found = async {
        loop {
            let signal = discovered.next().await.ok_or(NetworkErrorCode::Platform)?;
            let args = signal.args()?;

            let Some((peer, adv_data)) = parse_discovered(&args.args) else {
                continue;
            };

            if peer.id != service.id {
                continue;
            }

            debug!("Discovered {} over Wi-Fi PAF: {:?}", peer, adv_data);

            if let Some(result) = on_found(peer, &adv_data) {
                break Ok::<_, NetworkError>(result);
            }
        }
    };

    match select(found, Timer::after_secs(timeout_secs as _)).await {
        Either::First(result) => result,
        Either::Second(_) => {
            warn!("No matching device found over Wi-Fi PAF");

            Err(NetworkErrorCode::NotFound.into())
        }
    }
}

/// Feed the packets received for the service with this ID to `paftp`.
///
/// Calls `on_found` when the peer only tells that it found the service.
async fn process_incoming(
    received: &mut NANReceiveStream,
    id: u32,
    paftp: &Paftp,
    on_found: impl Fn(),
) -> Result<(), NetworkError> {
    loop {
        let signal = received.next().await.ok_or(NetworkErrorCode::Platform)?;
        let args = signal.args()?;

        let Some((peer, data)) = parse_received(&args.args) else {
            continue;
        };

        if peer.id != id {
            continue;
        }

        match data {
            Some(data) => paftp.process_incoming(peer, &data)?,
            None => on_found(),
        }
    }
}

/// Send the packets of `paftp`.
async fn process_outgoing(
    interface: &InterfaceProxy<'_>,
    paftp: &Paftp,
) -> Result<(), NetworkError> {
    let mut buf = [0; MAX_PAFTP_SEGMENT_SIZE];

    loop {
        while let Some((len, peer)) = paftp.process_outgoing(&mut buf)? {
            let args = HashMap::from([
                ("handle", peer.id.into()),
                ("req_instance_id", peer.peer_id.into()),
                ("peer_addr", format_mac(&peer.mac).into()),
                ("ssi", buf[..len].to_vec().into()),
            ]);

            interface.nan_transmit(by_ref(&args)).await?;
        }

        paftp.wait_outgoing().await;
    }
}

/// Parse the arguments of the `NANDiscoveryResult` signal.
/// Returns `None` if they are not for a commissionable Matter device.
fn parse_discovered(args: &HashMap<&str, Value<'_>>) -> Option<(PafAddr, AdvData)> {
    if get_u32(args, "srv_proto_type")? != SERVICE_PROTO_MATTER {
        return None;
    }

    let peer = PafAddr {
        mac: get_mac(args)?,
        id: get_u32(args, "subscribe_id")?,
        peer_id: get_u32(args, "publish_id")?,
    };

    Some((peer, AdvData::parse_paf_service_info(&get_info(args)?)?))
}

/// Parse the arguments of the `NANReceive` signal.
/// Returns the peer, and the packet if there is one.
fn parse_received(args: &HashMap<&str, Value<'_>>) -> Option<(PafAddr, Option<Vec<u8>>)> {
    let peer = PafAddr {
        mac: get_mac(args)?,
        id: get_u32(args, "id")?,
        peer_id: get_u32(args, "peer_id")?,
    };

    Some((peer, get_info(args).filter(|info| !info.is_empty())))
}

fn get_u32(args: &HashMap<&str, Value<'_>>, key: &str) -> Option<u32> {
    args.get(key)?.downcast_ref().ok()
}

fn get_info(args: &HashMap<&str, Value<'_>>) -> Option<Vec<u8>> {
    args.get("ssi")?.try_clone().ok()?.try_into().ok()
}

fn get_mac(args: &HashMap<&str, Value<'_>>) -> Option<[u8; 6]> {
    parse_mac(args.get("peer_addr")?.downcast_ref().ok()?)
}

fn format_mac(mac: &[u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;

    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

fn parse_mac(str: &str) -> Option<[u8; 6]> {
    let mut mac = [0; 6];
    let mut parts = str.split(':');

    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }

    parts.next().is_none().then_some(mac)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex, Weak};

    use zbus::connection::Builder;
    use zbus::fdo;
    use zbus::interface;
    use zbus::object_server::SignalEmitter;
    use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue};
    use zbus::Guid;

    use super::*;
    use crate::utils::futures::block_on;

    const PATH: &str = "/fi/w1/wpa_supplicant1/Interfaces/0";
    const DISCRIMINATOR: u16 = 0xabc;

    type Args = HashMap<String, OwnedValue>;

    /// The state of a simulated node
    #[derive(Default)]
    struct Node {
        connection: Option<Connection>,
        /// The ID and arguments of the service which is published or subscribed to
        service: Option<(u32, Args)>,
        /// The node and the ID of the subscriber that the publisher selected.
        /// It ignores the others, as long as it is not published again.
        selected: Option<(usize, u32)>,
        next_id: u32,
        cancelled: Vec<u32>,
        fail_transmit: bool,
    }

    impl Node {
        fn service_id(&self) -> Option<u32> {
            self.service.as_ref().map(|service| service.0)
        }
    }

    /// The publisher is node 0, and the others are subscribers
    type Nodes = Arc<[Mutex<Node>; 3]>;

    /// The global object of a simulated wpa-supplicant
    struct Supplicant;

    #[interface(name = "fi.w1.wpa_supplicant1")]
    impl Supplicant {
        fn get_interface(&self, ifname: &str) -> fdo::Result<OwnedObjectPath> {
            if ifname == "wlan0" {
                Ok(ObjectPath::from_static_str_unchecked(PATH).into())
            } else {
                Err(fdo::Error::Failed("unknown interface".into()))
            }
        }
    }

    /// The interface object of a simulated wpa-supplicant, in reach of the other node
    struct Interface {
        nodes: Nodes,
        index: usize,
    }

    impl Interface {
        fn start(&self, args: Args) -> u32 {
            let mut node = self.nodes[self.index].lock().unwrap();

            // So that the IDs of the two nodes differ
            node.next_id += 1;
            let id = node.next_id + 10 * self.index as u32;
            node.service = Some((id, args));
            node.selected = None;

            id
        }

        fn cancel(&self, id: u32) {
            let mut node = self.nodes[self.index].lock().unwrap();

            if node.service_id() == Some(id) {
                node.service = None;
            }
            node.cancelled.push(id);
        }

        fn mac(index: usize) -> String {
            format_mac(&[2, 0, 0, 0, 0, index as u8])
        }
    }

    async fn emit(nodes: &Nodes, index: usize, signal: &str, args: &HashMap<&str, Value<'_>>) {
        let Some(connection) = nodes[index].lock().unwrap().connection.clone() else {
            return;
        };

        // Fails at the end of the test
        let _ = connection
            .emit_signal(
                None::<&str>,
                PATH,
                "fi.w1.wpa_supplicant1.Interface",
                signal,
                &(args,),
            )
            .await;
    }

    /// What happens over the air, as with the real wpa-supplicant
    async fn run_radio(nodes: Weak<[Mutex<Node>; 3]>) {
        for tick in 0usize.. {
            std::thread::sleep(std::time::Duration::from_millis(50));

            let Some(nodes) = nodes.upgrade() else {
                break;
            };

            // Not always the same one first
            let order = if tick % 2 == 0 { [1, 2] } else { [2, 1] };

            // The announcements, which all subscribers receive
            if tick % 10 == 0 && nodes[0].lock().unwrap().selected.is_none() {
                for index in order {
                    discovered(&nodes, index).await;
                }
            }

            for index in order {
                let subscriber = {
                    let node = nodes[index].lock().unwrap();

                    node.service.as_ref().map(|(id, args)| {
                        (
                            *id,
                            bool::try_from(&args["active"]).unwrap(),
                            args.get("ssi").map(|ssi| ssi.try_clone().unwrap()),
                        )
                    })
                };

                let Some((id, active, info)) = subscriber else {
                    continue;
                };

                let publish_id = {
                    let mut node = nodes[0].lock().unwrap();

                    let Some(publish_id) = node.service_id() else {
                        continue;
                    };

                    match node.selected {
                        Some(selected) if selected != (index, id) => continue,
                        // Passive subscribers only answer the announcements
                        Some(_) if !active => continue,
                        None if !active && tick % 10 != 0 => continue,
                        _ => node.selected = Some((index, id)),
                    }

                    publish_id
                };

                let mut args = HashMap::from([("peer_addr", Interface::mac(index).into())]);

                if active {
                    args.insert("publish_id", publish_id.into());
                    args.insert("subscribe_id", id.into());
                    args.insert("srv_proto_type", SERVICE_PROTO_MATTER.into());
                    args.insert("ssi", Vec::<u8>::try_from(info.unwrap()).unwrap().into());
                    emit(&nodes, 0, "NANReplied", &args).await;

                    discovered(&nodes, index).await;
                } else {
                    args.insert("id", publish_id.into());
                    args.insert("peer_id", id.into());
                    emit(&nodes, 0, "NANReceive", &args).await;
                }
            }
        }
    }

    /// The subscriber `index` receives what the publisher publishes
    async fn discovered(nodes: &Nodes, index: usize) {
        let Some(id) = nodes[index].lock().unwrap().service_id() else {
            return;
        };

        let published = nodes[0]
            .lock()
            .unwrap()
            .service
            .as_ref()
            .map(|(id, args)| (*id, args["ssi"].try_clone().unwrap()));

        let Some((publish_id, info)) = published else {
            return;
        };

        let args = HashMap::from([
            ("subscribe_id", id.into()),
            ("publish_id", publish_id.into()),
            ("peer_addr", Interface::mac(0).into()),
            ("fsd", true.into()),
            ("fsd_gas", false.into()),
            ("srv_proto_type", SERVICE_PROTO_MATTER.into()),
            ("ssi", Vec::<u8>::try_from(info).unwrap().into()),
        ]);

        emit(nodes, index, "NANDiscoveryResult", &args).await;
    }

    #[interface(name = "fi.w1.wpa_supplicant1.Interface")]
    impl Interface {
        #[zbus(name = "NANPublish")]
        fn nan_publish(&self, args: Args) -> u32 {
            self.start(args)
        }

        #[zbus(name = "NANSubscribe")]
        fn nan_subscribe(&self, args: Args) -> u32 {
            self.start(args)
        }

        #[zbus(name = "NANCancelPublish")]
        fn nan_cancel_publish(&self, id: u32) {
            self.cancel(id);
        }

        #[zbus(name = "NANCancelSubscribe")]
        fn nan_cancel_subscribe(&self, id: u32) {
            self.cancel(id);
        }

        #[zbus(name = "NANTransmit")]
        async fn nan_transmit(&self, args: Args) -> fdo::Result<()> {
            let id = u32::try_from(&args["handle"]).unwrap();
            let peer_id = u32::try_from(&args["req_instance_id"]).unwrap();
            let to = <&str>::try_from(&args["peer_addr"]).unwrap();
            let info = Vec::<u8>::try_from(args["ssi"].try_clone().unwrap()).unwrap();

            let peer = parse_mac(to).unwrap()[5] as usize;

            {
                let node = self.nodes[self.index].lock().unwrap();

                if node.fail_transmit || node.service_id() != Some(id) {
                    return Err(fdo::Error::Failed("failed to transmit follow-up".into()));
                }
            }

            {
                let node = self.nodes[peer].lock().unwrap();
                let selected = node.selected.unwrap_or((self.index, id));

                if node.service_id() != Some(peer_id) || selected != (self.index, id) {
                    // Lost
                    return Ok(());
                }
            }

            let args = HashMap::from([
                ("id", peer_id.into()),
                ("peer_id", id.into()),
                ("peer_addr", Self::mac(self.index).into()),
                ("ssi", info.into()),
            ]);

            emit(&self.nodes, peer, "NANReceive", &args).await;

            Ok(())
        }
    }

    /// Nodes in reach of each other, and the connections to their wpa-supplicants
    async fn nodes() -> (Nodes, [Connection; 3]) {
        let nodes = Nodes::default();
        let mut connections = Vec::new();

        for index in 0..3 {
            let (client, server) = UnixStream::pair().unwrap();
            let guid = Guid::generate();

            let server = Builder::async_io_unix_stream(server)
                .server(guid)
                .unwrap()
                .p2p()
                .serve_at("/fi/w1/wpa_supplicant1", Supplicant)
                .unwrap()
                .serve_at(
                    PATH,
                    Interface {
                        nodes: nodes.clone(),
                        index,
                    },
                )
                .unwrap()
                .build();
            let client = Builder::async_io_unix_stream(client).p2p().build();

            let (server, client) = futures_lite::future::try_zip(server, client).await.unwrap();

            nodes[index].lock().unwrap().connection = Some(server);
            connections.push(client);
        }

        let radio = Arc::downgrade(&nodes);
        std::thread::spawn(move || futures_lite::future::block_on(run_radio(radio)));

        (nodes, connections.try_into().unwrap())
    }

    fn adv_data() -> AdvData {
        AdvData::parse_paf_service_info(&[0, 0xbc, 0x0a, 0x01, 0x80, 0xf1, 0xff]).unwrap()
    }

    /// Run `f` against a publisher, for at most 20 seconds
    async fn with_publisher<F>(connection: &Connection, paftp: &Paftp, f: F)
    where
        F: core::future::Future<Output = ()>,
    {
        let channels = Channels {
            others: &[5220, 5745],
            ..Default::default()
        };
        let adv_data = adv_data();

        let publisher = run_publisher(connection, "wlan0", channels, &adv_data, paftp);

        match select3(publisher, f, Timer::after_secs(20)).await {
            crate::utils::futures::Either3::First(result) => panic!("{result:?}"),
            crate::utils::futures::Either3::Second(()) => (),
            crate::utils::futures::Either3::Third(_) => panic!("timeout"),
        }
    }

    async fn published(nodes: &Nodes) -> u32 {
        loop {
            if let Some(id) = nodes[0].lock().unwrap().service_id() {
                break id;
            }

            Timer::after_millis(10).await;
        }
    }

    fn filter(discriminator: u16) -> CommissionableFilter {
        CommissionableFilter {
            discriminator: Some(discriminator),
            ..Default::default()
        }
    }

    /// Find the device, and wait until the session is established
    async fn start_session(connection: &Connection, paftp: &Paftp) {
        let subscription =
            Subscription::new(connection, "wlan0", DEFAULT_FREQ, &filter(DISCRIMINATOR), 8)
                .await
                .unwrap();
        let peer = subscription.peer();

        let established = async {
            while !paftp.is_session_established(peer) {
                Timer::after_millis(10).await;
            }
        };

        match select(subscription.run(paftp), established).await {
            Either::First(result) => panic!("{result:?}"),
            Either::Second(()) => (),
        }
    }

    #[test]
    fn mac_addresses() {
        let mac = [0x02, 0xab, 0, 1, 0xff, 9];

        assert_eq!(format_mac(&mac), "02:ab:00:01:ff:09");
        assert_eq!(parse_mac("02:ab:00:01:ff:09"), Some(mac));

        for str in [
            "",
            "02:ab:00:01:ff",
            "02:ab:00:01:ff:09:01",
            "02:ab:00:01:ff:xx",
        ] {
            assert_eq!(parse_mac(str), None);
        }
    }

    #[test]
    fn service_info() {
        let adv_data = adv_data();

        assert_eq!(adv_data.discriminator(), DISCRIMINATOR);
        assert_eq!((adv_data.vid(), adv_data.pid()), (0xfff1, 0x8001));
        assert_eq!(
            adv_data.paf_service_info(),
            [0, 0xbc, 0x0a, 0x01, 0x80, 0xf1, 0xff]
        );

        assert!(AdvData::parse_paf_service_info(&[0; 6]).is_none());
        assert!(AdvData::parse_paf_service_info(&[1; 7]).is_none());
    }

    /// A commissioner finds a device and exchanges large messages with it
    #[test]
    fn discovery_and_session() {
        block_on(async {
            let (nodes, [publ_conn, sub_conn, _]) = nodes().await;
            let (publ, sub) = (Paftp::new(), Paftp::new());

            with_publisher(&publ_conn, &publ, async {
                published(&nodes).await;

                {
                    let node = nodes[0].lock().unwrap();
                    let args = &node.service.as_ref().unwrap().1;

                    assert_eq!(<&str>::try_from(&args["srv_name"]), Ok("_matterc._udp"));
                    assert_eq!(u8::try_from(&args["srv_proto_type"]), Ok(3));
                    assert_eq!(u16::try_from(&args["freq"]), Ok(2437));
                    assert_eq!(u16::try_from(&args["ttl"]), Ok(3600));
                    assert_eq!(args["freq_list"].value_signature().to_string(), "aq");
                }

                // As with a manual pairing code. Not with `scan` first, which would use another
                // subscription, that the device ignores.
                let filter = CommissionableFilter {
                    short_discriminator: Some(0xa),
                    ..Default::default()
                };
                let subscription = Subscription::new(&sub_conn, "wlan0", DEFAULT_FREQ, &filter, 5)
                    .await
                    .unwrap();
                let peer = subscription.peer();
                assert_eq!(peer.mac, [2, 0, 0, 0, 0, 0]);

                let exchange = async {
                    let mut buf = [0; 2048];

                    for index in 0..20 {
                        let request = [index; 1200];
                        sub.send(&request, peer).await.unwrap();

                        let (len, from) = publ.recv(&mut buf).await.unwrap();
                        assert_eq!(buf[..len], request);

                        let response = [index + 100; 900];
                        publ.send(&response, from).await.unwrap();

                        let (len, _) = sub.recv(&mut buf).await.unwrap();
                        assert_eq!(buf[..len], response);
                    }
                };

                match select(subscription.run(&sub), exchange).await {
                    Either::First(result) => panic!("{result:?}"),
                    Either::Second(()) => (),
                }

                while nodes[1].lock().unwrap().cancelled != [11] {
                    Timer::after_millis(10).await;
                }
            })
            .await;

            while nodes[0].lock().unwrap().cancelled != [1] {
                Timer::after_millis(10).await;
            }
        });
    }

    #[test]
    fn device_not_found() {
        block_on(async {
            let (_nodes, [publ_conn, sub_conn, _]) = nodes().await;
            let publ = Paftp::new();

            with_publisher(&publ_conn, &publ, async {
                let result =
                    Subscription::new(&sub_conn, "wlan0", DEFAULT_FREQ, &filter(1), 1).await;

                assert!(matches!(
                    result.map(|_| ()).unwrap_err().code(),
                    NetworkErrorCode::NotFound
                ));

                assert!(
                    Subscription::new(&sub_conn, "wlan1", DEFAULT_FREQ, &filter(1), 1)
                        .await
                        .is_err()
                );
            })
            .await;
        });
    }

    /// A failure to send ends the session, and the device is then available again
    #[test]
    fn transmit_failures() {
        block_on(async {
            let (nodes, [publ_conn, sub_conn, _]) = nodes().await;
            let (publ, sub) = (Paftp::new(), Paftp::new());

            with_publisher(&publ_conn, &publ, async {
                let subscribe = || async {
                    Subscription::new(&sub_conn, "wlan0", DEFAULT_FREQ, &filter(DISCRIMINATOR), 5)
                        .await
                        .unwrap()
                };

                nodes[1].lock().unwrap().fail_transmit = true;
                assert!(subscribe().await.run(&sub).await.is_err());

                // The device cannot answer
                nodes[1].lock().unwrap().fail_transmit = false;
                nodes[0].lock().unwrap().fail_transmit = true;
                let subscription = subscribe().await;
                let peer = subscription.peer();
                select(subscription.run(&sub), Timer::after_millis(300)).await;
                assert!(!sub.is_session_established(peer));

                nodes[0].lock().unwrap().fail_transmit = false;
                start_session(&sub_conn, &sub).await;
            })
            .await;
        });
    }

    /// The device is available again after a session, and after somebody only looked at it
    #[test]
    fn reconnection() {
        block_on(async {
            let (nodes, [publ_conn, sub_conn, other_conn]) = nodes().await;
            let (publ, sub) = (Paftp::new(), Paftp::new());
            publ.set_timeouts(1, 2);

            with_publisher(&publ_conn, &publ, async {
                let check = |_: &AdvData| {
                    let node = nodes[2].lock().unwrap();
                    let args = &node.service.as_ref().unwrap().1;

                    assert_eq!(bool::try_from(&args["active"]), Ok(false));
                    assert!(!args.contains_key("ssi"));

                    Some(())
                };

                scan(
                    &other_conn,
                    "wlan0",
                    DEFAULT_FREQ,
                    &Default::default(),
                    5,
                    check,
                )
                .await
                .unwrap();

                start_session(&sub_conn, &sub).await;
                let id = published(&nodes).await;

                start_session(&other_conn, &sub).await;
                assert_ne!(published(&nodes).await, id);
            })
            .await;
        });
    }

    /// A commissioner that looks for another device does not prevent others from finding this one
    #[test]
    fn other_commissioner() {
        block_on(async {
            let (nodes, [publ_conn, sub_conn, other_conn]) = nodes().await;
            let (publ, sub) = (Paftp::new(), Paftp::new());

            with_publisher(&publ_conn, &publ, async {
                let other = async {
                    let filter = filter(1);
                    let result =
                        Subscription::new(&other_conn, "wlan0", DEFAULT_FREQ, &filter, 20).await;

                    panic!("{:?}", result.map(|_| ()));
                };

                let session = async {
                    while nodes[0].lock().unwrap().selected.is_none() {
                        Timer::after_millis(10).await;
                    }

                    start_session(&sub_conn, &sub).await;
                };

                select(other, session).await;
            })
            .await;
        });
    }

    /// The device is published again when its publication ends
    #[test]
    fn publication_ends() {
        block_on(async {
            let (nodes, [publ_conn, ..]) = nodes().await;
            let publ = Paftp::new();

            with_publisher(&publ_conn, &publ, async {
                let id = published(&nodes).await;

                let connection = nodes[0].lock().unwrap().connection.clone().unwrap();
                let emitter = SignalEmitter::new(&connection, PATH).unwrap();

                while published(&nodes).await == id {
                    emitter
                        .emit(
                            "fi.w1.wpa_supplicant1.Interface",
                            "NANPublishTerminated",
                            &(id, "timeout"),
                        )
                        .await
                        .unwrap();

                    Timer::after_millis(50).await;
                }
            })
            .await;
        });
    }
}
