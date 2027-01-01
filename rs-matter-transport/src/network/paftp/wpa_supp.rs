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
//! - A commissioner calls [`Subscription::new`] with the discriminator of the device, and
//!   then [`Subscription::run`]. If it only has a part of the discriminator, as with a manual
//!   pairing code, it calls [`scan`] first.

use std::collections::HashMap;

use futures_lite::StreamExt;

use zbus::proxy::CacheProperties;
use zbus::zvariant::Value;
use zbus::Connection;

use crate::error::{Error, ErrorCode};
use crate::network::btp::AdvData;
use crate::network::mdns::CommissionableFilter;
use crate::network::PafAddr;
use crate::utils::futures::{select, select3, Coalesce, Either};
use crate::utils::timers::Timer;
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

/// How long a device is published at once. This is the longest commissioning window.
const PUBLISH_TTL_SECS: u16 = 15 * 60;

/// How long to wait before publishing a device again.
const REPUBLISH_DELAY_MS: u64 = 500;

/// For how long a device which somebody answered ignores everybody else.
pub const PAUSE_SECS: u16 = 60;

/// The error for an argument that wpa-supplicant does not know.
const INVALID_ARGS_ERROR: &str = "fi.w1.wpa_supplicant1.InvalidArgs";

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
/// Returns only on errors. The device is no longer published once the future is dropped.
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
) -> Result<(), Error> {
    let interface = interface(connection, ifname).await?;

    // Before publishing, so as not to miss any
    let mut received = interface.receive_nan_receive().await?;
    let mut terminated = interface.receive_nan_publish_terminated().await?;

    loop {
        // The sessions do not outlive the publication, as its ID is a part of their address
        paftp.reset();

        let service = Service::publish(&interface, channels, adv_data).await?;

        info!(
            "Publishing the Matter service over Wi-Fi PAF on {}, ID {}",
            ifname, service.id
        );

        let ended = async {
            loop {
                let signal = terminated
                    .next()
                    .await
                    .ok_or(ErrorCode::NoNetworkInterface)?;
                let args = signal.args()?;

                if args.publish_id == service.id {
                    info!("The Wi-Fi PAF publication ended: {}", args.reason);

                    break Ok(());
                }
            }
        };

        select3(
            ended,
            process_incoming(&mut received, service.id, paftp),
            select(
                async {
                    loop {
                        // Another commissioner might come
                        if let Err(err) = process_outgoing(&interface, paftp).await {
                            warn!("PAFTP: closing the session, cannot send: {:?}", err);
                            paftp.reset();
                        }
                    }
                },
                async {
                    loop {
                        paftp.wait_timeout().await;

                        warn!("PAFTP: closing the session, the peer does not answer");
                        paftp.reset();
                    }
                },
            )
            .coalesce(),
        )
        .coalesce()
        .await?;

        // In case wpa-supplicant ends it at once each time
        Timer::after_millis(REPUBLISH_DELAY_MS).await;
    }
}

/// Look for commissionable devices, and report each one which matches `filter` to `on_found`,
/// possibly several times.
///
/// Returns the first value that `on_found` returns, or `NoNetworkInterface` if there is none
/// before the timeout.
///
/// Unless wpa-supplicant supports the `discovery_only` argument, a device which is found
/// ignores new subscriptions for [`PAUSE_SECS`]. So, the timeout of a [`Subscription`] that
/// follows should be longer than that.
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
) -> Result<R, Error>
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
    /// Look for the device with this discriminator.
    ///
    /// Returns `NoNetworkInterface` if it is not found before the timeout.
    ///
    /// # Arguments
    /// - `connection`: The connection to the D-Bus system bus
    /// - `ifname`: The name of the Wi-Fi interface
    /// - `freq`: The frequency of the channel to look on, in MHz. Usually [`DEFAULT_FREQ`].
    /// - `discriminator`: The complete discriminator, of 12 bits. Devices ignore commissioners
    ///   which look for another one.
    /// - `timeout_secs`: How long to look for
    pub async fn new(
        connection: &'a Connection,
        ifname: &str,
        freq: u16,
        discriminator: u16,
        timeout_secs: u16,
    ) -> Result<Self, Error> {
        let interface = interface(connection, ifname).await?;

        // Before subscribing, so as not to miss any
        let received = interface.receive_nan_receive().await?;

        let mut discovered = interface.receive_nan_discovery_result().await?;

        // The subscription also has to last for the session that follows
        let ttl_secs = timeout_secs.saturating_add(PUBLISH_TTL_SECS);
        let service = Service::subscribe(&interface, freq, discriminator, ttl_secs).await?;

        let peer = discover(&service, &mut discovered, timeout_secs, |peer, adv_data| {
            (adv_data.discriminator() == discriminator).then_some(peer)
        })
        .await?;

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
    /// Returns only on errors, including when the device stops answering.
    ///
    /// To try again, look for the device again: it would take another session with the same
    /// address for a duplicate.
    pub async fn run(mut self, paftp: &Paftp) -> Result<(), Error> {
        let interface = self.service.interface.clone();
        let mut terminated = interface.receive_nan_subscribe_terminated().await?;
        let id = self.service.id;

        paftp.connect(self.peer);

        let ended = async {
            loop {
                let signal = terminated
                    .next()
                    .await
                    .ok_or(ErrorCode::NoNetworkInterface)?;
                let args = signal.args()?;

                if args.subscribe_id == id {
                    warn!("The Wi-Fi PAF subscription ended: {}", args.reason);

                    break Err(ErrorCode::NoNetworkInterface.into());
                }
            }
        };

        let result = select3(
            ended,
            process_incoming(&mut self.received, id, paftp),
            select(process_outgoing(&interface, paftp), async {
                paftp.wait_timeout().await;

                warn!("PAFTP: the device does not answer");

                Err(ErrorCode::RxTimeout.into())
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
    ) -> Result<Self, Error> {
        let mut args = service_args(channels.freq, PUBLISH_TTL_SECS, Some(adv_data));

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
    ) -> Result<Self, Error> {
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
    ) -> Result<Self, Error> {
        let mut args = service_args(freq, ttl_secs, None);
        args.insert("active", false.into());
        // Do not answer the devices
        args.insert("discovery_only", true.into());

        let id = match interface.nan_subscribe(by_ref(&args)).await {
            Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == INVALID_ARGS_ERROR => {
                warn!(
                    "This wpa-supplicant cannot only look for devices: those found might ignore us for {}s",
                    PAUSE_SECS
                );

                args.remove("discovery_only");
                interface.nan_subscribe(by_ref(&args)).await
            }
            result => result,
        }?;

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
) -> Result<InterfaceProxy<'a>, Error> {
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
) -> Result<R, Error>
where
    F: FnMut(PafAddr, &AdvData) -> Option<R>,
{
    debug!("Looking for Matter devices over Wi-Fi PAF");

    let found = async {
        loop {
            let signal = discovered
                .next()
                .await
                .ok_or(ErrorCode::NoNetworkInterface)?;
            let args = signal.args()?;

            let Some((peer, adv_data)) = parse_discovered(&args.args) else {
                continue;
            };

            if peer.id != service.id {
                continue;
            }

            debug!("Discovered {} over Wi-Fi PAF: {:?}", peer, adv_data);

            if let Some(result) = on_found(peer, &adv_data) {
                break Ok::<_, Error>(result);
            }
        }
    };

    match select(found, Timer::after_secs(timeout_secs as _)).await {
        Either::First(result) => result,
        Either::Second(_) => {
            warn!("No matching device found over Wi-Fi PAF");

            Err(ErrorCode::NoNetworkInterface.into())
        }
    }
}

/// Feed the packets received for the service with this ID to `paftp`.
async fn process_incoming(
    received: &mut NANReceiveStream,
    id: u32,
    paftp: &Paftp,
) -> Result<(), Error> {
    loop {
        let signal = received.next().await.ok_or(ErrorCode::NoNetworkInterface)?;
        let args = signal.args()?;

        let Some((peer, data)) = parse_received(&args.args) else {
            continue;
        };

        if peer.id == id {
            paftp.process_incoming(peer, &data)?;
        }
    }
}

/// Send the packets of `paftp`.
async fn process_outgoing(interface: &InterfaceProxy<'_>, paftp: &Paftp) -> Result<(), Error> {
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
/// Returns `None` if there is no packet in it.
fn parse_received(args: &HashMap<&str, Value<'_>>) -> Option<(PafAddr, Vec<u8>)> {
    let peer = PafAddr {
        mac: get_mac(args)?,
        id: get_u32(args, "id")?,
        peer_id: get_u32(args, "peer_id")?,
    };

    Some((peer, get_info(args)?))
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
    use std::sync::{Arc, Mutex};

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
        next_id: u32,
        cancelled: Vec<u32>,
        fail_transmit: bool,
        /// Whether `discovery_only` is supported
        discovery_only: bool,
    }

    /// The publisher is node 0, and the subscriber node 1
    type Nodes = Arc<[Mutex<Node>; 2]>;

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "fi.w1.wpa_supplicant1")]
    enum SupplicantError {
        #[zbus(error)]
        ZBus(zbus::Error),
        InvalidArgs(String),
    }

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

            id
        }

        fn cancel(&self, id: u32) {
            let mut node = self.nodes[self.index].lock().unwrap();

            if node.service.as_ref().is_some_and(|service| service.0 == id) {
                node.service = None;
            }
            node.cancelled.push(id);
        }

        fn mac(index: usize) -> String {
            format_mac(&[2, 0, 0, 0, 0, index as u8])
        }
    }

    async fn emit(nodes: &Nodes, index: usize, signal: &str, args: &HashMap<&str, Value<'_>>) {
        let connection = nodes[index].lock().unwrap().connection.clone().unwrap();

        connection
            .emit_signal(
                None::<&str>,
                PATH,
                "fi.w1.wpa_supplicant1.Interface",
                signal,
                &(args,),
            )
            .await
            .unwrap();
    }

    #[interface(name = "fi.w1.wpa_supplicant1.Interface")]
    impl Interface {
        #[zbus(name = "NANPublish")]
        fn nan_publish(&self, args: Args) -> u32 {
            self.start(args)
        }

        #[zbus(name = "NANSubscribe")]
        async fn nan_subscribe(&self, args: Args) -> Result<u32, SupplicantError> {
            if args.contains_key("discovery_only")
                && !self.nodes[self.index].lock().unwrap().discovery_only
            {
                return Err(SupplicantError::InvalidArgs("discovery_only".into()));
            }

            let id = self.start(args);

            let published =
                self.nodes[0]
                    .lock()
                    .unwrap()
                    .service
                    .as_ref()
                    .map(|(publish_id, args)| {
                        (
                            *publish_id,
                            Vec::<u8>::try_from(args["ssi"].try_clone().unwrap()).unwrap(),
                        )
                    });

            if let Some((publish_id, info)) = published {
                let args = HashMap::from([
                    ("subscribe_id", id.into()),
                    ("publish_id", publish_id.into()),
                    ("peer_addr", Self::mac(0).into()),
                    ("fsd", true.into()),
                    ("fsd_gas", false.into()),
                    ("srv_proto_type", SERVICE_PROTO_MATTER.into()),
                    ("ssi", info.into()),
                ]);

                // Later, as the caller does not know the ID yet
                let nodes = self.nodes.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    futures_lite::future::block_on(emit(&nodes, 1, "NANDiscoveryResult", &args));
                });
            }

            Ok(id)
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

            let peer = 1 - self.index;
            assert_eq!(to, Self::mac(peer));

            {
                let node = self.nodes[self.index].lock().unwrap();

                if node.fail_transmit || node.service.as_ref().map(|service| service.0) != Some(id)
                {
                    return Err(fdo::Error::Failed("failed to transmit follow-up".into()));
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

    /// Two nodes in reach of each other, and the connections to their wpa-supplicants
    async fn nodes() -> (Nodes, [Connection; 2]) {
        let nodes = Nodes::default();
        let mut connections = Vec::new();

        for index in 0..2 {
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

        (nodes, connections.try_into().unwrap())
    }

    fn adv_data() -> AdvData {
        AdvData::parse_paf_service_info(&[0, 0xbc, 0x0a, 0x01, 0x80, 0xf1, 0xff]).unwrap()
    }

    /// Run `f` against a publisher, for at most 10 seconds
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

        match select3(publisher, f, Timer::after_secs(10)).await {
            crate::utils::futures::Either3::First(result) => panic!("{result:?}"),
            crate::utils::futures::Either3::Second(()) => (),
            crate::utils::futures::Either3::Third(_) => panic!("timeout"),
        }
    }

    async fn published(nodes: &Nodes) -> u32 {
        loop {
            if let Some((id, _)) = nodes[0].lock().unwrap().service.as_ref() {
                break *id;
            }

            Timer::after_millis(10).await;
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
            let (nodes, [publ_conn, sub_conn]) = nodes().await;
            let (publ, sub) = (Paftp::new(), Paftp::new());

            with_publisher(&publ_conn, &publ, async {
                published(&nodes).await;

                {
                    let node = nodes[0].lock().unwrap();
                    let args = &node.service.as_ref().unwrap().1;

                    assert_eq!(<&str>::try_from(&args["srv_name"]), Ok("_matterc._udp"));
                    assert_eq!(u8::try_from(&args["srv_proto_type"]), Ok(3));
                    assert_eq!(u16::try_from(&args["freq"]), Ok(2437));
                    assert_eq!(u16::try_from(&args["ttl"]), Ok(900));
                    assert_eq!(args["freq_list"].value_signature().to_string(), "aq");
                }

                // As with a manual pairing code
                let filter = CommissionableFilter {
                    short_discriminator: Some(0xa),
                    ..Default::default()
                };
                let found = scan(&sub_conn, "wlan0", DEFAULT_FREQ, &filter, 5, |adv_data| {
                    Some(adv_data.discriminator())
                })
                .await
                .unwrap();
                assert_eq!(found, DISCRIMINATOR);

                let subscription = Subscription::new(&sub_conn, "wlan0", DEFAULT_FREQ, found, 5)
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

                // Both the scan and the subscription are cancelled
                while nodes[1].lock().unwrap().cancelled != [11, 12] {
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
            let (_nodes, [publ_conn, sub_conn]) = nodes().await;
            let publ = Paftp::new();

            with_publisher(&publ_conn, &publ, async {
                let result = Subscription::new(&sub_conn, "wlan0", DEFAULT_FREQ, 1, 1).await;

                assert!(matches!(
                    result.map(|_| ()).unwrap_err().code(),
                    ErrorCode::NoNetworkInterface
                ));

                assert!(Subscription::new(&sub_conn, "wlan1", DEFAULT_FREQ, 1, 1)
                    .await
                    .is_err());
            })
            .await;
        });
    }

    /// A failure to send ends the session of the subscriber, but the device stays published
    #[test]
    fn transmit_failures() {
        block_on(async {
            let (nodes, [publ_conn, sub_conn]) = nodes().await;
            let (publ, sub) = (Paftp::new(), Paftp::new());

            with_publisher(&publ_conn, &publ, async {
                let id = published(&nodes).await;

                let subscribe = || async {
                    Subscription::new(&sub_conn, "wlan0", DEFAULT_FREQ, DISCRIMINATOR, 5)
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
                assert_eq!(published(&nodes).await, id);

                nodes[0].lock().unwrap().fail_transmit = false;
                let subscription = subscribe().await;
                let peer = subscription.peer();
                select(subscription.run(&sub), async {
                    while !sub.is_session_established(peer) {
                        Timer::after_millis(10).await;
                    }
                })
                .await;
                assert!(sub.is_session_established(peer));
            })
            .await;
        });
    }

    /// A wpa-supplicant with and without support for `discovery_only`
    #[test]
    fn scan_arguments() {
        block_on(async {
            let (nodes, [publ_conn, sub_conn]) = nodes().await;
            let publ = Paftp::new();

            with_publisher(&publ_conn, &publ, async {
                published(&nodes).await;

                for discovery_only in [false, true] {
                    nodes[1].lock().unwrap().discovery_only = discovery_only;

                    let check = |_: &AdvData| {
                        let node = nodes[1].lock().unwrap();
                        let args = &node.service.as_ref().unwrap().1;

                        assert_eq!(args.contains_key("discovery_only"), discovery_only);
                        assert_eq!(bool::try_from(&args["active"]), Ok(false));
                        assert!(!args.contains_key("ssi"));

                        Some(())
                    };

                    scan(
                        &sub_conn,
                        "wlan0",
                        DEFAULT_FREQ,
                        &Default::default(),
                        5,
                        check,
                    )
                    .await
                    .unwrap();
                }
            })
            .await;
        });
    }

    /// The device is published again when its publication ends
    #[test]
    fn publication_ends() {
        block_on(async {
            let (nodes, [publ_conn, _sub_conn]) = nodes().await;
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
