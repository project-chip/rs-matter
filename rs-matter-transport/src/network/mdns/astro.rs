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

//! An mDNS implementation based on the `astro-dnssd` crate.
//! Supports both service advertisement (responder) and service discovery (querier).
//! (On Linux requires the Avahi daemon to be installed and running; does not work with `systemd-resolved`.)

use astro_dnssd::{
    DNSServiceBuilder, RegisteredDnsService, Service, ServiceBrowserBuilder, ServiceEventType,
};

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::network::mdns::{DottedName, MdnsRemoteService};
use crate::network::MatterLocalService;
use crate::network::{NetworkError, NetworkErrorCode};
use crate::utils::futures::{select3, Coalesce};
use crate::utils::storage;
use crate::utils::timers::Timer;
use crate::{MdnsResponder, Transport, TransportHost};

/// Interval between non-blocking polls of the OS browser while resolving or browsing.
const BROWSE_POLL_INTERVAL_MS: u64 = 50;

/// An mDNS implementation for Matter utilizing the `astro-dnssd` crate.
/// In theory, it should work on all of Linux, MacOS and Windows, however only known to work on MacOSX.
///
/// NOTE: For Linux, you need to install the avahi-compat libraries. E.g., on Ubuntu:
/// `sudo apt install -y libavahi-compat-libdnssd-dev libavahi-compat-libdnssd1`
pub struct AstroMdns {
    services: HashMap<MatterLocalService, RegisteredDnsService>,
}

impl Default for AstroMdns {
    fn default() -> Self {
        Self::new()
    }
}

impl AstroMdns {
    /// Create a new `AstroMdns`.
    pub fn new() -> Self {
        Self {
            services: HashMap::new(),
        }
    }

    /// Run the mDNS responder + querier.
    ///
    /// # Arguments
    /// - `matter`: A reference to the Matter instance to get mDNS services from.
    pub async fn run(&mut self, node: &dyn TransportHost) -> Result<(), NetworkError> {
        let responder = node.transport().mdns_responder();
        let mut respond = core::pin::pin!(self.run_respond(node));
        let mut resolve = core::pin::pin!(Self::run_resolve(node, &responder));
        let mut browse = core::pin::pin!(Self::run_browse(node, &responder));

        select3(&mut respond, &mut resolve, &mut browse)
            .coalesce()
            .await
    }

    /// Publish the local Matter services and keep them in sync with the stack.
    async fn run_respond(&mut self, node: &dyn TransportHost) -> Result<(), NetworkError> {
        loop {
            node.transport().wait_mdns().await;

            let mut services = HashSet::new();
            node.mdns_services(&mut |service| {
                services.insert(service);

                Ok(())
            })?;

            info!("mDNS services changed, updating...");

            self.update_services(node, &services)?;

            info!("mDNS services updated");
        }
    }

    /// Resolve a requested operational or commissionable instance.
    ///
    /// `astro-dnssd` has no targeted "resolve this instance" call, so we browse
    /// the requested service's type and match its instance label, then resolve
    /// the address and deposit it. Polled non-blocking with a yield, only while
    /// the resolve is in flight.
    async fn run_resolve(
        node: &dyn TransportHost,
        responder: &MdnsResponder<'_>,
    ) -> Result<(), NetworkError> {
        loop {
            let service = responder.wait_resolve_request().await;

            let mut name_buf: storage::String<128> = storage::String::new();
            service.instance_name(&mut name_buf);
            let label = name_buf.split('.').next().unwrap_or("").to_string();

            let browser = ServiceBrowserBuilder::new(service.service_type())
                .browse()
                .map_err(|e| {
                    error!("Failed to create service browser: {:?}", e);
                    NetworkErrorCode::Platform
                })?;

            while node.transport().mdns_resolve_in_flight() {
                match browser.recv_timeout(Duration::ZERO) {
                    Ok(svc)
                        if svc.event_type == ServiceEventType::Added
                            && svc.name == label
                            && !svc.hostname.is_empty() =>
                    {
                        let Some((svc, addrs)) =
                            lookup(node.transport(), move || resolve_addresses(svc)).await
                        else {
                            break;
                        };

                        if !addrs.is_empty() {
                            // Match is by the full instance name we requested.
                            node.transport().try_deposit_mdns_resolve(
                                &MdnsRemoteService {
                                    instance_name: DottedName(name_buf.as_str()),
                                    port: Some(svc.port),
                                    addrs: addrs.iter().map(SocketAddr::ip),
                                    txt: txt_iter(&svc),
                                    scope_id: link_local_scope_id(&addrs, svc.interface_index),
                                },
                                // The DNS-SD daemon owns the host A/AAAA records; this
                                // backend never sees the local interface addresses.
                                &[],
                            );
                        }
                    }
                    Ok(_) => {} // A different instance, a removal or an unresolved service.
                    Err(astro_dnssd::BrowseError::Timeout) => {}
                    Err(e) => debug!("Browse error: {:?}", e),
                }

                Timer::after_millis(BROWSE_POLL_INTERVAL_MS).await;
            }
        }
    }

    /// Browse operational or commissionable instances via the system DNS-SD daemon.
    ///
    /// Browse matches on instance names and TXT records, both already supplied
    /// by `astro-dnssd`. Only a subsequent resolve needs the host addresses.
    async fn run_browse(
        node: &dyn TransportHost,
        responder: &MdnsResponder<'_>,
    ) -> Result<(), NetworkError> {
        loop {
            let query = responder.wait_browse_request().await;

            let browser = ServiceBrowserBuilder::new(query.base_service_type())
                .browse()
                .map_err(|e| {
                    error!("Failed to create service browser: {:?}", e);
                    NetworkErrorCode::Platform
                })?;

            while node.transport().mdns_browse_in_flight() {
                match browser.recv_timeout(Duration::ZERO) {
                    Ok(service) if service.event_type == ServiceEventType::Added => {
                        node.transport()
                            .try_deposit_mdns_browse(&MdnsRemoteService {
                                instance_name: DottedName(service.name.as_str()),
                                port: None,
                                addrs: core::iter::empty::<IpAddr>(),
                                txt: txt_iter(&service),
                                scope_id: 0,
                            });
                    }
                    Ok(_) => {}
                    Err(astro_dnssd::BrowseError::Timeout) => {}
                    Err(e) => debug!("Browse error: {:?}", e),
                }

                Timer::after_millis(BROWSE_POLL_INTERVAL_MS).await;
            }
        }
    }

    fn update_services(
        &mut self,
        node: &dyn TransportHost,
        services: &HashSet<MatterLocalService>,
    ) -> Result<(), NetworkError> {
        for service in services {
            if !self.services.contains_key(service) {
                info!("Registering mDNS service: {:?}", service);
                let registered = self.register(node, service)?;
                self.services.insert(service.clone(), registered);
            }
        }

        loop {
            let removed = self
                .services
                .iter()
                .find(|(service, _)| !services.contains(service));

            if let Some((service, _)) = removed {
                info!("Deregistering mDNS service: {:?}", service);
                self.services.remove(&service.clone());
            } else {
                break;
            }
        }

        Ok(())
    }

    fn register(
        &mut self,
        node: &dyn TransportHost,
        service: &MatterLocalService,
    ) -> Result<RegisteredDnsService, NetworkError> {
        // Scratch buffer for expanding `MatterLocalService` into a `MdnsLocalService` view —
        // the strings (name, subtypes, TXT values) are formatted into this buffer.
        let mut buf = [0u8; 512];
        let (service, _) = service.service(node, &mut buf)?;

        // Materialize subtypes once: we need both `is_empty` and `join`.
        let subtypes: Vec<&str> = service.service_subtypes.clone().collect();
        let composite_service_type = if !subtypes.is_empty() {
            format!(
                "{}.{},{}",
                service.service,
                service.protocol,
                subtypes.join(",")
            )
        } else {
            format!("{}.{}", service.service, service.protocol)
        };

        let mut builder =
            DNSServiceBuilder::new(&composite_service_type, service.port).with_name(service.name);

        for (k, v) in service.txt_kvs.clone() {
            trace!("mDNS TXT key {} val {}", k, v);
            builder = builder.with_key_value(k.to_string(), v.to_string());
        }

        let svc = builder.register().map_err(|e| {
            error!("Failed to register mDNS service: {:?}", e);
            NetworkErrorCode::Platform
        })?;

        Ok(svc)
    }
}

/// Keep the executor free to run the transport's timeout. If the caller leaves,
/// let the responder take the next request even if the OS lookup is still running.
async fn lookup<T: Send + 'static>(
    transport: &Transport,
    lookup: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let _ = std::thread::spawn(move || sender.send(lookup()));

    while transport.mdns_resolve_in_flight() {
        if let Ok(answer) = receiver.try_recv() {
            return Some(answer);
        }

        Timer::after_millis(BROWSE_POLL_INTERVAL_MS).await;
    }

    None
}

fn resolve_addresses(service: Service) -> (Service, Vec<SocketAddr>) {
    // Apple DNS-SD resolves on the discovery interface and returns the first
    // batch of addresses without waiting for an absent address family.
    #[cfg(target_vendor = "apple")]
    let addresses =
        service.resolve_socket_addrs(Duration::from_millis(Transport::RESOLVE_TIMEOUT_MS.into()));
    #[cfg(not(target_vendor = "apple"))]
    let addresses = {
        use std::net::ToSocketAddrs;
        (service.hostname.as_str(), service.port)
            .to_socket_addrs()
            .map(Iterator::collect)
    };

    (service, addresses.unwrap_or_default())
}

fn txt_iter(service: &Service) -> impl Iterator<Item = (&str, &str)> + Clone {
    service
        .txt_record
        .iter()
        .flatten()
        .map(|(key, value)| (key.as_str(), value.as_str()))
}

/// Prefer the resolved link-local address's scope. Use the discovery
/// interface only if the resolver did not supply a scope.
fn link_local_scope_id(addrs: &[SocketAddr], interface_index: Option<u32>) -> u32 {
    let mut scope = 0;
    for addr in addrs {
        let SocketAddr::V6(v6) = addr else { continue };
        if v6.ip().is_unicast_link_local() {
            if v6.scope_id() != 0 {
                return v6.scope_id();
            }
            scope = interface_index.unwrap_or(0);
        }
    }
    scope
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use core::pin::pin;
    use std::sync::mpsc;
    use std::time::Duration;

    use futures_lite::future::{block_on, poll_once};

    use super::{link_local_scope_id, lookup};
    use crate::error::TransportErrorCode;
    use crate::network::MatterRemoteService;
    use crate::Transport;

    #[test]
    fn link_local_scope_prefers_the_resolved_interface() {
        let global = "[2001:db8::1]:5540".parse().unwrap();
        let unscoped = "[fe80::1]:5540".parse().unwrap();
        let scoped = "[fe80::2%7]:5540".parse().unwrap();

        assert_eq!(link_local_scope_id(&[global], Some(3)), 0);
        assert_eq!(link_local_scope_id(&[unscoped], Some(3)), 3);
        assert_eq!(link_local_scope_id(&[unscoped, scoped], Some(3)), 7);
    }

    #[test]
    fn resolve_times_out_while_os_lookup_is_blocked() {
        let transport = Transport::new(None);
        let responder = transport.mdns_responder();
        let service = MatterRemoteService::Operational {
            compressed_fabric_id: 0x1122,
            node_id: 0x3344,
        };

        block_on(async {
            let mut request = pin!(transport.resolve(service, 50));
            assert!(poll_once(request.as_mut()).await.is_none());
            responder.wait_resolve_request().await;

            // Hold the worker until both the caller and responder have moved on.
            // Bound the wait so a regression fails instead of hanging the test.
            let (started, ready) = mpsc::channel();
            let (release, gate) = mpsc::channel();
            let limit = Duration::from_secs(5);
            let mut pending = pin!(lookup(&transport, move || {
                started.send(()).unwrap();
                gate.recv_timeout(limit)
            }));
            assert!(poll_once(pending.as_mut()).await.is_none());
            ready.recv_timeout(limit).unwrap();

            assert_eq!(
                request.await.unwrap_err().code(),
                TransportErrorCode::NotFound
            );
            assert!(pending.await.is_none());
            release.send(()).unwrap();
        });
    }
}
