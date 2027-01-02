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

//! This module contains a wireless manager that - post commissioning - tries to maintain the wireless connectivity.

use core::ops::ControlFlow;
use core::pin::pin;

use crate::dm::clusters::net_comm::{
    self, NetCtlError, NetCtlErrorCode, Networks, NetworksCell, NetworksError, NetworksErrorCode,
    WirelessCreds,
};
use crate::dm::clusters::wifi_diag;
use crate::utils::futures::{select, Coalesce, Either};
use crate::utils::timers::{Duration, Instant, Timer};

use super::thread::Thread;
use super::{NetChangeNotif, OwnedWirelessNetworkId};

/// The maximum size of one network credentials
pub const MAX_CREDS_SIZE: usize = 256;

/// The pauses in ms between the attempts of `ConnectNetwork` to connect, within
/// `NetCtl::connect_max_time_seconds` (see `connect_with_retries`)
///
/// Short, as the commissioner waits for the outcome, and that time bounds the attempts anyway
pub const CONNECT_NETWORK_DELAYS_MS: &[u32] = &[500, 1_000, 2_000, 2_000, 2_000];

/// The pauses in ms between the attempts of the wireless manager to connect to a network,
/// before it moves on to the next network
const MGR_CONNECT_DELAYS_MS: &[u32] = &[2_000, 5_000];

/// The pause in ms of the wireless manager after it failed to connect to each of the networks,
/// before it tries them again. It doubles after each such round, up to
/// `MGR_ROUND_DELAY_MAX_MS`, and starts over once connected
const MGR_ROUND_DELAY_MIN_MS: u32 = 1_000;

/// The longest pause in ms of the wireless manager between two rounds over the networks
const MGR_ROUND_DELAY_MAX_MS: u32 = 300_000;

/// A wireless manager that - post commissioning - tries to maintain the wireless connectivity.
///
/// It does so by by connecting to the networks in a round-robin fashion
/// and retrying multiple times the current network in case of a failure,
/// prior to moving to the next network. After a round in which it could connect
/// to none of them, it waits for longer and longer before the next round.
///
/// Run by the Network Commissioning handler owning the networks store.
pub(crate) struct WirelessMgr<'a, N, T, F> {
    networks: &'a NetworksCell<N>,
    net_ctl: &'a T,
    buf: &'a mut [u8; MAX_CREDS_SIZE],
    on_connection: F,
}

impl<'a, N, T, F> WirelessMgr<'a, N, T, F>
where
    N: Networks,
    T: net_comm::NetCtl + net_comm::NetCtlStatus + wifi_diag::WirelessDiag + NetChangeNotif,
    F: FnMut(bool),
{
    /// Creates a new `WirelessMgr` instance.
    ///
    /// # Arguments
    /// - `networks`: A reference to the networks storage.
    /// - `net_ctl`: A reference to the network controller.
    /// - `buf`: A mutable buffer used as temp credentials storage.
    /// - `on_connection`: Told each time the manager sees the node connect
    ///   (`true`) to a stored network, or lose its connection.
    pub const fn new(
        networks: &'a NetworksCell<N>,
        net_ctl: &'a T,
        buf: &'a mut [u8; MAX_CREDS_SIZE],
        on_connection: F,
    ) -> Self {
        Self {
            networks,
            net_ctl,
            buf,
            on_connection,
        }
    }

    /// Runs the wireless manager.
    ///
    /// This function will try to connect to the networks in a round-robin fashion
    /// and will retry multiple times the current network in case of a failure, prior to
    /// moving to the next network. After a round in which it could connect to none of them,
    /// it waits for longer and longer before the next round.
    ///
    /// Fails only if the stored networks do. A failure of the controller counts as not
    /// being connected.
    pub async fn run(&mut self) -> Result<(), NetworksError> {
        loop {
            // Stay hands-off while the store is unmanaged: either the device
            // was never commissioned (store empty), or network changes are
            // currently staged under an armed fail-safe - in both cases the
            // commissioner drives connectivity explicitly via
            // `ConnectNetwork`, and the manager must not race it.
            // Also stay hands-off while the interface is disabled.
            Self::wait_while_inactive(self.networks).await?;

            // The store became managed (commit or revert), so start trying to
            // connect to the networks. Do it while the networks don't change.
            let mut changed = pin!(async {
                self.networks.wait_changed().await;

                Ok(())
            });
            let mut connect = pin!(Self::run_connect(
                self.networks,
                self.net_ctl,
                self.buf,
                &mut self.on_connection
            ));

            select(&mut changed, &mut connect).coalesce().await?;
        }
    }

    async fn run_connect(
        networks: &NetworksCell<N>,
        net_ctl: &T,
        buf: &mut [u8],
        mut on_connection: impl FnMut(bool),
    ) -> Result<(), NetworksError> {
        // Try to connect to the networks in a round-robin fashion until we succeed or the commissioning status changes.

        // A "connected" device parks the manager here - but only while the
        // network it is connected to is (still) one of the stored ones. When
        // the fail-safe expires and reverts the networks store, the device
        // may well remain attached to a network that is no longer stored
        // (`TC_CNET_4_12`: `ConnectNetwork` moved it to a staged network,
        // then the fail-safe rolled the store back) - treating plain
        // "connected" as terminal would strand it there forever, because the
        // cluster handler that performed the staged connect is not coming
        // back to undo it. Skipping the wait sends the manager into the
        // round-robin below, which moves the device back onto a stored
        // network.
        //
        // Racing the commissioner is not a concern here: every staged
        // (fail-safe-gated) network mutation - `AddOrUpdate*` / `Remove` /
        // `Reorder` / `ConnectNetwork` - flips the store to unmanaged, so
        // for the remainder of such a window [`WirelessMgr::run`] holds the
        // manager in `wait_while_inactive` instead of here.
        if Self::connected_network_stored(networks, net_ctl)? {
            on_connection(true);
            Self::wait_while_connected(net_ctl).await;
            on_connection(false);
        }

        // The networks do not change while this runs (`run` starts it over when they do),
        // so neither does their count
        let mut networks_count = 0;
        networks.access(|networks| {
            networks.networks(&mut |_| {
                networks_count += 1;

                ControlFlow::Continue(())
            })
        })?;

        let mut network_id = OwnedWirelessNetworkId::new();
        let mut failed_count = 0;
        let mut round_delay_ms = MGR_ROUND_DELAY_MIN_MS;

        loop {
            let creds = Self::next_creds(
                networks,
                (!network_id.is_empty()).then(|| network_id.as_slice()),
                buf,
            )?;

            network_id.clear();

            if let Some(creds) = creds {
                match creds {
                    WirelessCreds::Wifi { ssid, .. } => {
                        network_id
                            .extend_from_slice(ssid)
                            .map_err(|_| NetworksError::new(NetworksErrorCode::InvalidValue))?;
                    }
                    WirelessCreds::Thread { dataset_tlv } => {
                        network_id
                            .extend_from_slice(Thread::dataset_ext_pan_id(dataset_tlv)?)
                            .map_err(|_| NetworksError::new(NetworksErrorCode::InvalidValue))?;
                    }
                }

                loop {
                    if connect_with_retries(net_ctl, &creds, MGR_CONNECT_DELAYS_MS, None)
                        .await
                        .is_err()
                    {
                        // We failed to (re)connect to the current network after multiple attempts,
                        // try the next one
                        break;
                    }

                    // The link may already be down. Count this as a failed attempt
                    // so we back off after a round instead of retrying without yielding.
                    if !Self::connected(net_ctl) {
                        break;
                    }

                    failed_count = 0;
                    round_delay_ms = MGR_ROUND_DELAY_MIN_MS;

                    on_connection(true);
                    Self::wait_while_connected(net_ctl).await;
                    on_connection(false);
                }

                failed_count += 1;

                if failed_count >= networks_count {
                    // None of the networks connected: wait before trying them again, so that
                    // a network that is down for long does not get an attempt every few seconds
                    warn!(
                        "Failed to connect to any network, trying again in {}ms",
                        round_delay_ms
                    );

                    Timer::after_millis(round_delay_ms.into()).await;

                    failed_count = 0;
                    round_delay_ms = (round_delay_ms * 2).min(MGR_ROUND_DELAY_MAX_MS);
                }
            } else {
                // No networks to connect to, wait for a change in the networks state before trying again
                core::future::pending::<()>().await;
            }
        }
    }

    /// Look up the credentials for a specific `network_id`, copying them into
    /// `buf` and returning a `WirelessCreds` borrowing from it. Mirrors
    /// [`WirelessMgr::next_creds`] but selects a network by ID rather than by
    /// round-robin position.
    #[cfg(test)]
    fn creds<'d>(
        networks: &NetworksCell<N>,
        network_id: &[u8],
        buf: &'d mut [u8],
    ) -> Result<WirelessCreds<'d>, NetworksError> {
        let offsets = networks.access(|networks| creds_offsets(networks, network_id, buf))?;

        Ok(rebuild_creds(buf, offsets))
    }

    fn next_creds<'d>(
        networks: &NetworksCell<N>,
        last_network_id: Option<&[u8]>,
        buf: &'d mut [u8],
    ) -> Result<Option<WirelessCreds<'d>>, NetworksError> {
        let mut copied = None;

        networks.access(|networks| {
            networks.next_creds(last_network_id, &mut |creds| {
                copied = Some(copy_creds(buf, creds));
            })
        })?;

        let offsets = copied.transpose()?;

        Ok(offsets.map(|offsets| rebuild_creds(buf, offsets)))
    }

    /// Whether the network of the last (successful) connect operation is
    /// present in the networks store.
    ///
    /// An unknown last network (no connect recorded yet) counts as "not
    /// stored": if the device nevertheless reports link-level connectivity,
    /// the manager proceeds to (re)connect to a stored network, which is at
    /// worst an idempotent re-connect.
    ///
    /// NB: the last-operation network ID is also updated by directed *scans*,
    /// so a scan of a foreign network while connected can make this
    /// spuriously return `false` once - the resulting reconnect to the
    /// current network is benign.
    fn connected_network_stored(
        networks: &NetworksCell<N>,
        net_ctl: &T,
    ) -> Result<bool, NetworksError> {
        let stored = net_ctl.last_network_id(|id| {
            let Some(id) = id.filter(|id| !id.is_empty()) else {
                return Ok(false);
            };

            let mut found = false;

            networks
                .access(|networks| {
                    networks.networks(&mut |network_id| {
                        found |= network_id == id;

                        ControlFlow::Continue(())
                    })
                })
                .map(|()| found)
        });

        stored.unwrap_or_else(|e| {
            // As good as an unknown last network
            warn!("Cannot get the last connected network: {:?}", e);

            Ok(false)
        })
    }

    /// Whether the node is connected. Not if the controller cannot tell, so that the
    /// manager tries to connect, with its usual pauses.
    fn connected(net_ctl: &T) -> bool {
        net_ctl.connected().unwrap_or_else(|e| {
            warn!("Cannot get the connection status: {:?}", e);

            false
        })
    }

    async fn wait_while_connected(net_ctl: &T) {
        while Self::connected(net_ctl) {
            net_ctl.wait_changed().await;
        }
    }

    async fn wait_while_inactive(networks: &NetworksCell<N>) -> Result<(), NetworksError> {
        loop {
            let active = networks.access(|networks| {
                Ok::<_, NetworksError>(networks.managed()? && networks.enabled()?)
            })?;
            if active {
                break Ok(());
            }

            networks.wait_changed().await;
        }
    }
}

/// Connect `net_ctl` to the network with ID `network_id` among `networks`,
/// retrying a few times.
///
/// Serves a `ConnectNetwork` deferred by non-concurrent commissioning: the
/// commissioner sends it over BLE, while the operational network cannot run
/// yet, so the connect is replayed once BLE is torn down and the operational
/// network is up - still before `CommissioningComplete`. `buf` holds the
/// credentials meanwhile.
pub async fn connect_once<N, T>(
    networks: N,
    net_ctl: T,
    network_id: &[u8],
    buf: &mut [u8; MAX_CREDS_SIZE],
) -> Result<(), NetCtlError>
where
    N: Networks,
    T: net_comm::NetCtl,
{
    let offsets = creds_offsets(&networks, network_id, buf)
        .inspect_err(|e| error!("Cannot get the credentials to connect with: {:?}", e))?;

    let timeout_ms = u32::from(net_ctl.connect_max_time_seconds()) * 1000;

    connect_with_retries(
        net_ctl,
        &rebuild_creds(buf, offsets),
        CONNECT_NETWORK_DELAYS_MS,
        Some(timeout_ms),
    )
    .await
}

/// Connect `net_ctl` to the network of `creds`, retrying a failed attempt after each of the
/// pauses in `delays_ms` in turn, so up to `delays_ms.len() + 1` attempts.
///
/// With `timeout_ms`, it gives up when that time is up: an attempt still running then is
/// cancelled, and a failed one is not retried if the pause would take it past that time.
pub async fn connect_with_retries<T>(
    net_ctl: T,
    creds: &WirelessCreds<'_>,
    delays_ms: &[u32],
    timeout_ms: Option<u32>,
) -> Result<(), NetCtlError>
where
    T: net_comm::NetCtl,
{
    let deadline = timeout_ms.map_or(Instant::MAX, |timeout_ms| {
        Instant::now() + Duration::from_millis(timeout_ms.into())
    });
    let mut delays_ms = delays_ms.iter().copied();
    let mut last_err = None;

    let result = loop {
        info!("Connecting to network with ID {}", creds);

        let result = match select(net_ctl.connect(creds), Timer::at(deadline)).await {
            Either::First(result) => result,
            // Out of time: why the previous attempt failed says more than the timeout
            Either::Second(()) => {
                break Err(
                    last_err.unwrap_or_else(|| NetCtlErrorCode::OtherConnectionFailure.into())
                )
            }
        };

        let Err(e) = result else {
            break Ok(());
        };

        let Some(delay_ms) = delays_ms.next() else {
            break Err(e);
        };

        let delay = Duration::from_millis(delay_ms.into());
        if deadline.saturating_duration_since(Instant::now()) <= delay {
            break Err(e);
        }

        warn!(
            "Connection to network with ID {} failed: {:?}, retrying in {}ms",
            creds, e, delay_ms
        );

        last_err = Some(e);
        Timer::after(delay).await;
    };

    if let Err(e) = &result {
        error!("Failed to connect to network with ID {}: {:?}", creds, e);
    }

    result
}

/// Copy the credentials of the network with ID `network_id` into `buf`,
/// returning their offsets (see [`copy_creds`]).
///
/// Fails with `NetworkIdNotFound` if there is no such network.
fn creds_offsets(
    networks: &dyn Networks,
    network_id: &[u8],
    buf: &mut [u8],
) -> Result<(usize, Option<usize>), NetworksError> {
    let mut copied = Err(NetworksErrorCode::NetworkIdNotFound.into());

    networks.creds(network_id, &mut |creds| copied = copy_creds(buf, creds))?;

    copied
}

/// Copy the credentials yielded by a `Networks` accessor into `buf`,
/// returning the byte offsets of the copied fields: `(len1, Some(len2))` for
/// WiFi (`ssid` then `pass`), or `(len1, None)` for Thread (the dataset TLV).
///
/// The yielded `WirelessCreds` borrow from the (locked) networks storage, so
/// they cannot outlive the accessor; copying into the caller's `buf` lets the
/// credentials be used (e.g. passed to `connect`) outside the lock. Pair with
/// [`rebuild_creds`] to turn the offsets back into a borrowing
/// `WirelessCreds`.
fn copy_creds(
    buf: &mut [u8],
    creds: &WirelessCreds,
) -> Result<(usize, Option<usize>), NetworksError> {
    match creds {
        WirelessCreds::Wifi { ssid, pass } => {
            if ssid.len() + pass.len() > buf.len() {
                error!("SSID and password too large");
                return Err(NetworksErrorCode::InvalidValue.into());
            }

            buf[..ssid.len()].copy_from_slice(ssid);
            buf[ssid.len()..][..pass.len()].copy_from_slice(pass);

            Ok((ssid.len(), Some(pass.len())))
        }
        WirelessCreds::Thread { dataset_tlv } => {
            if dataset_tlv.len() > buf.len() {
                error!("Dataset TLV too large");
                return Err(NetworksErrorCode::InvalidValue.into());
            }

            buf[..dataset_tlv.len()].copy_from_slice(dataset_tlv);

            Ok((dataset_tlv.len(), None))
        }
    }
}

/// Reconstruct a `WirelessCreds` borrowing from `buf`, given the offsets
/// returned by [`copy_creds`].
fn rebuild_creds(buf: &[u8], (len1, len2): (usize, Option<usize>)) -> WirelessCreds<'_> {
    if let Some(len2) = len2 {
        WirelessCreds::Wifi {
            ssid: &buf[..len1],
            pass: &buf[len1..][..len2],
        }
    } else {
        WirelessCreds::Thread {
            dataset_tlv: &buf[..len1],
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    use core::cell::Cell;
    use core::ops::ControlFlow;

    use crate::dm::clusters::net_comm::{
        self, NetCtlError, NetCtlErrorCode, NetCtlStatus, NetworkScanInfo, NetworkType, Networks,
        NetworksCell, NetworksErrorCode, WirelessCreds,
    };
    use crate::dm::clusters::wifi_diag;
    use crate::dm::networks::wireless::wifi::WifiNetworks;
    use crate::dm::networks::NetChangeNotif;
    use crate::utils::futures::{block_on, yield_now};
    use crate::utils::storage::Vec;
    use crate::utils::sync::blocking::{CellMutex, Mutex};
    use crate::utils::sync::MaybeSend;

    // ── Helper: create NetworksCell<WifiNetworks> with entries ──

    type TestNetworks = NetworksCell<WifiNetworks<4>>;

    fn make_networks(entries: &[(&[u8], &[u8])], managed: bool) -> TestNetworks {
        let shared = NetworksCell::new(WifiNetworks::new());

        shared.access(|networks| {
            for &(ssid, pass) in entries {
                networks
                    .add_or_update(&WirelessCreds::Wifi { ssid, pass })
                    .unwrap();
            }

            if managed {
                networks.set_managed(true).unwrap();
            }
        });

        shared
    }

    // ── Fake NetCtl (no production equivalent with controllable state) ──

    struct FakeNetCtl {
        connected: CellMutex<bool>,
        /// How many `connect` calls fail (with `AuthFailure`) before the next one
        /// succeeds, or hangs if `connect_hangs`.
        connect_fails_remaining: CellMutex<u32>,
        connect_hangs: bool,
        drop_first_connection: bool,
        /// Whether the controller cannot tell its status
        status_fails: bool,
        connect_calls: CellMutex<u32>,
        /// The SSID of the last `connect` call (successful or not) - what a
        /// `NetCtlWithStatusImpl` would report as `LastNetworkID`. Seedable
        /// by tests to model a device attached to a network the manager did
        /// not connect itself (e.g. via the cluster's `ConnectNetwork`).
        last_network_id: Mutex<Vec<u8, 32>>,
    }

    impl FakeNetCtl {
        fn new() -> Self {
            Self {
                connected: CellMutex::new(false),
                connect_fails_remaining: CellMutex::new(0),
                connect_hangs: false,
                drop_first_connection: false,
                status_fails: false,
                connect_calls: CellMutex::new(0),
                last_network_id: Mutex::new(Vec::new()),
            }
        }

        fn with_connected_to(network_id: &[u8]) -> Self {
            let this = Self::new();

            this.connected.lock(|connected| *connected = true);
            this.last_network_id.lock(|last| {
                last.extend_from_slice(network_id).unwrap();
            });

            this
        }
    }

    impl net_comm::NetCtl for FakeNetCtl {
        fn net_type(&self) -> NetworkType {
            NetworkType::Wifi
        }

        async fn scan<F>(&self, _network: Option<&[u8]>, _f: F) -> Result<(), NetCtlError>
        where
            F: FnMut(&NetworkScanInfo) -> ControlFlow<()> + MaybeSend,
        {
            Err(NetCtlErrorCode::Busy.into())
        }

        async fn connect(&self, creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
            self.connect_calls.lock(|calls| *calls += 1);

            if let WirelessCreds::Wifi { ssid, .. } = creds {
                self.last_network_id.lock(|last| {
                    last.clear();
                    last.extend_from_slice(ssid).unwrap();
                });
            }

            let failed = self.connect_fails_remaining.lock(|remaining| {
                let failed = *remaining > 0;
                if failed {
                    *remaining -= 1;
                }
                failed
            });

            if failed {
                Err(NetCtlErrorCode::AuthFailure.into())
            } else if self.connect_hangs {
                core::future::pending().await
            } else {
                let dropped = self.drop_first_connection && self.connect_calls.lock(|n| *n == 1);
                self.connected.lock(|connected| *connected = !dropped);
                Ok(())
            }
        }
    }

    impl net_comm::NetCtlStatus for FakeNetCtl {
        fn last_networking_status(
            &self,
        ) -> Result<Option<net_comm::NetworkCommissioningStatusEnum>, NetCtlError> {
            Ok(None)
        }

        fn last_network_id<F, R>(&self, f: F) -> Result<R, NetCtlError>
        where
            F: FnOnce(Option<&[u8]>) -> R,
        {
            if self.status_fails {
                return Err(NetCtlErrorCode::Other.into());
            }

            Ok(self
                .last_network_id
                .lock(|last| f((!last.is_empty()).then_some(last.as_slice()))))
        }

        fn last_connect_error_value(&self) -> Result<Option<i32>, NetCtlError> {
            Ok(None)
        }
    }

    impl wifi_diag::WirelessDiag for FakeNetCtl {
        fn connected(&self) -> Result<bool, NetCtlError> {
            if self.status_fails {
                return Err(NetCtlErrorCode::Other.into());
            }

            Ok(self.connected.lock(|v| *v))
        }
    }

    impl NetChangeNotif for FakeNetCtl {
        async fn wait_changed(&self) {
            core::future::pending().await
        }
    }

    // Type alias for the test WirelessMgr
    type TestMgr<'a> = WirelessMgr<'a, WifiNetworks<4>, FakeNetCtl, fn(bool)>;

    // ── next_creds tests ──

    #[test]
    fn next_creds_empty_returns_none() {
        let networks = make_networks(&[], false);
        let mut buf = [0u8; MAX_CREDS_SIZE];

        let result = TestMgr::next_creds(&networks, None, &mut buf).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn next_creds_single_wifi() {
        let networks = make_networks(&[(b"MySSID", b"MyPass")], false);
        let mut buf = [0u8; MAX_CREDS_SIZE];

        let creds = TestMgr::next_creds(&networks, None, &mut buf)
            .unwrap()
            .unwrap();
        match creds {
            WirelessCreds::Wifi { ssid, pass } => {
                assert_eq!(ssid, b"MySSID");
                assert_eq!(pass, b"MyPass");
            }
            _ => panic!("Expected WiFi creds"),
        }
    }

    #[test]
    fn next_creds_single_wifi_wraps_to_itself() {
        let networks = make_networks(&[(b"Only", b"Net")], false);
        let mut buf = [0u8; MAX_CREDS_SIZE];

        let creds = TestMgr::next_creds(&networks, Some(b"Only"), &mut buf)
            .unwrap()
            .unwrap();
        match creds {
            WirelessCreds::Wifi { ssid, .. } => assert_eq!(ssid, b"Only"),
            _ => panic!("Expected WiFi creds"),
        }
    }

    #[test]
    fn next_creds_round_robin() {
        let networks = make_networks(
            &[
                (b"Net1", b"Pass1"),
                (b"Net2", b"Pass2"),
                (b"Net3", b"Pass3"),
            ],
            false,
        );
        let mut buf = [0u8; MAX_CREDS_SIZE];

        // None → first network
        let creds = TestMgr::next_creds(&networks, None, &mut buf)
            .unwrap()
            .unwrap();
        assert!(matches!(creds, WirelessCreds::Wifi { ssid, .. } if ssid == b"Net1"));

        // After Net1 → Net2
        let creds = TestMgr::next_creds(&networks, Some(b"Net1"), &mut buf)
            .unwrap()
            .unwrap();
        assert!(matches!(creds, WirelessCreds::Wifi { ssid, .. } if ssid == b"Net2"));

        // After Net2 → Net3
        let creds = TestMgr::next_creds(&networks, Some(b"Net2"), &mut buf)
            .unwrap()
            .unwrap();
        assert!(matches!(creds, WirelessCreds::Wifi { ssid, .. } if ssid == b"Net3"));

        // After Net3 → wraps to Net1
        let creds = TestMgr::next_creds(&networks, Some(b"Net3"), &mut buf)
            .unwrap()
            .unwrap();
        assert!(matches!(creds, WirelessCreds::Wifi { ssid, .. } if ssid == b"Net1"));
    }

    #[test]
    fn next_creds_unknown_last_id_returns_first() {
        let networks = make_networks(&[(b"Net1", b"Pass1"), (b"Net2", b"Pass2")], false);
        let mut buf = [0u8; MAX_CREDS_SIZE];

        let creds = TestMgr::next_creds(&networks, Some(b"NoSuchNet"), &mut buf)
            .unwrap()
            .unwrap();
        assert!(matches!(creds, WirelessCreds::Wifi { ssid, .. } if ssid == b"Net1"));
    }

    #[test]
    fn next_creds_copies_into_buffer() {
        let networks = make_networks(&[(b"SSID_A", b"secret123")], false);
        let mut buf = [0u8; MAX_CREDS_SIZE];

        let creds = TestMgr::next_creds(&networks, None, &mut buf)
            .unwrap()
            .unwrap();
        match creds {
            WirelessCreds::Wifi { ssid, pass } => {
                assert_eq!(ssid, b"SSID_A");
                assert_eq!(pass, b"secret123");
                assert_eq!(&buf[..6], b"SSID_A");
                assert_eq!(&buf[6..15], b"secret123");
            }
            _ => panic!("Expected WiFi creds"),
        }
    }

    // ── connect tests ──

    #[test]
    fn connect_succeeds_immediately() {
        let net_ctl = FakeNetCtl::new();
        let creds = WirelessCreds::Wifi {
            ssid: b"Test",
            pass: b"Pass",
        };

        block_on(async {
            let result = connect_with_retries(&net_ctl, &creds, &[10], None).await;
            assert!(result.is_ok());
            assert!(net_ctl.connected.lock(|v| *v));
        });

        assert_eq!(net_ctl.connect_calls.lock(|v| *v), 1);
    }

    #[test]
    fn connect_retries_a_failed_attempt() {
        let net_ctl = FakeNetCtl::new();
        net_ctl
            .connect_fails_remaining
            .lock(|remaining| *remaining = 1);
        let creds = WirelessCreds::Wifi {
            ssid: b"Test",
            pass: b"Pass",
        };

        block_on(async {
            let result = connect_with_retries(&net_ctl, &creds, &[10], None).await;
            assert!(result.is_ok());
        });

        assert_eq!(net_ctl.connect_calls.lock(|v| *v), 2);
    }

    #[test]
    fn connect_stops_after_the_last_pause() {
        let net_ctl = FakeNetCtl::new();
        net_ctl
            .connect_fails_remaining
            .lock(|remaining| *remaining = u32::MAX);
        let creds = WirelessCreds::Wifi {
            ssid: b"Test",
            pass: b"Pass",
        };

        block_on(async {
            let result = connect_with_retries(&net_ctl, &creds, &[10, 10], None).await;
            assert_eq!(result.unwrap_err().code(), NetCtlErrorCode::AuthFailure);
        });

        assert_eq!(net_ctl.connect_calls.lock(|v| *v), 3);
    }

    #[test]
    fn connect_stops_without_time_for_another_attempt() {
        let net_ctl = FakeNetCtl::new();
        net_ctl
            .connect_fails_remaining
            .lock(|remaining| *remaining = u32::MAX);
        let creds = WirelessCreds::Wifi {
            ssid: b"Test",
            pass: b"Pass",
        };

        block_on(async {
            let result = connect_with_retries(&net_ctl, &creds, &[200], Some(100)).await;
            assert_eq!(result.unwrap_err().code(), NetCtlErrorCode::AuthFailure);
        });

        assert_eq!(net_ctl.connect_calls.lock(|v| *v), 1);
    }

    #[test]
    fn connect_cancels_an_attempt_at_the_deadline() {
        let mut net_ctl = FakeNetCtl::new();
        net_ctl.connect_hangs = true;
        let creds = WirelessCreds::Wifi {
            ssid: b"Test",
            pass: b"Pass",
        };

        block_on(async {
            let result = connect_with_retries(&net_ctl, &creds, &[10], Some(100)).await;
            assert_eq!(
                result.unwrap_err().code(),
                NetCtlErrorCode::OtherConnectionFailure
            );
        });
    }

    #[test]
    fn connect_reports_the_previous_failure_when_cancelled() {
        let mut net_ctl = FakeNetCtl::new();
        net_ctl
            .connect_fails_remaining
            .lock(|remaining| *remaining = 1);
        net_ctl.connect_hangs = true;
        let creds = WirelessCreds::Wifi {
            ssid: b"Test",
            pass: b"Pass",
        };

        block_on(async {
            let result = connect_with_retries(&net_ctl, &creds, &[10], Some(200)).await;
            assert_eq!(result.unwrap_err().code(), NetCtlErrorCode::AuthFailure);
        });

        assert_eq!(net_ctl.connect_calls.lock(|v| *v), 2);
    }

    // ── commissioned tests ──

    #[test]
    fn wait_while_inactive_returns_when_managed() {
        let networks = make_networks(&[], true);

        block_on(async {
            let result = TestMgr::wait_while_inactive(&networks).await;
            assert!(result.is_ok());
        });
    }

    // ── connected-status tests ──

    #[test]
    fn wait_while_connected_returns_when_disconnected() {
        let net_ctl = FakeNetCtl::new();

        block_on(async {
            // FakeNetCtl starts disconnected, so this returns immediately.
            TestMgr::wait_while_connected(&net_ctl).await;
        });
    }

    // ── post-revert reconnect tests ──

    /// Run `fut` until `done` reports completion, panicking if `fut` exits
    /// first. `fut` is the (never-ending) manager future under test.
    async fn drive_until<F: core::future::Future + Unpin>(fut: F, done: impl Fn() -> bool) {
        use crate::utils::futures::{select, Either};

        let watcher = async {
            while !done() {
                yield_now().await;
            }
        };

        match select(fut, pin!(watcher)).await {
            Either::First(_) => panic!("manager future exited unexpectedly"),
            Either::Second(()) => {}
        }
    }

    #[test]
    fn run_connect_backs_off_when_the_link_is_already_down() {
        let networks = make_networks(&[(b"Stored", b"Pass")], true);
        let mut net_ctl = FakeNetCtl::new();
        // A second attempt would succeed, so an immediate retry fails the test without spinning.
        net_ctl.drop_first_connection = true;
        let mut buf = [0u8; MAX_CREDS_SIZE];

        block_on(async {
            let connect = pin!(TestMgr::run_connect(&networks, &net_ctl, &mut buf, |_| {
                panic!("Reported a connection that was already down")
            }));

            drive_until(connect, || net_ctl.connect_calls.lock(|calls| *calls > 0)).await;
        });

        assert_eq!(net_ctl.connect_calls.lock(|calls| *calls), 1);
    }

    #[test]
    fn run_connect_goes_on_when_the_controller_cannot_tell_its_status() {
        let networks = make_networks(&[(b"Stored", b"Pass")], true);
        let mut net_ctl = FakeNetCtl::with_connected_to(b"Stored");
        net_ctl.status_fails = true;
        let mut buf = [0u8; MAX_CREDS_SIZE];

        block_on(async {
            let connect = pin!(TestMgr::run_connect(&networks, &net_ctl, &mut buf, |_| {
                panic!("Reported a connection that is not known")
            }));

            drive_until(connect, || net_ctl.connect_calls.lock(|calls| *calls > 0)).await;
        });

        // Backed off after the attempt
        assert_eq!(net_ctl.connect_calls.lock(|calls| *calls), 1);
    }

    #[test]
    fn run_connect_reconnects_when_connected_network_not_stored() {
        // The device is attached to a network that is NOT in the store: the
        // `TC_CNET_4_12` ending, where a staged `ConnectNetwork` moved the
        // device and the fail-safe then reverted the store. "Connected" must
        // not park the manager; it must move the device onto a stored
        // network.
        let networks = make_networks(&[(b"Stored", b"Pass")], true);
        let net_ctl = FakeNetCtl::with_connected_to(b"Gone");
        let mut buf = [0u8; MAX_CREDS_SIZE];
        let reported = Cell::new(None);

        block_on(async {
            let connect = pin!(TestMgr::run_connect(
                &networks,
                &net_ctl,
                &mut buf,
                |connected| reported.set(Some(connected))
            ));

            drive_until(connect, || {
                net_ctl
                    .last_network_id(|id| id == Some(b"Stored".as_slice()))
                    .unwrap()
            })
            .await;
        });

        assert_eq!(net_ctl.connect_calls.lock(|v| *v), 1);
        // Connected to the stored network, as it is told.
        assert_eq!(reported.get(), Some(true));
    }

    #[test]
    fn run_connect_stays_put_when_connected_network_stored() {
        // The inverse: attached to a network that IS stored - the manager
        // must park in the connected-wait without issuing any connect.
        let networks = make_networks(&[(b"Stored", b"Pass")], true);
        let net_ctl = FakeNetCtl::with_connected_to(b"Stored");
        let mut buf = [0u8; MAX_CREDS_SIZE];

        block_on(async {
            let connect = pin!(TestMgr::run_connect(&networks, &net_ctl, &mut buf, |_| ()));

            // Give the manager a bounded number of polls to (wrongly) act.
            let polls = Cell::new(0u32);
            drive_until(connect, || {
                polls.set(polls.get() + 1);
                polls.get() > 64
            })
            .await;
        });

        assert_eq!(net_ctl.connect_calls.lock(|v| *v), 0);
    }

    // ── creds-by-id / connect_once tests (deferred non-concurrent connect) ──

    #[test]
    fn creds_by_id_returns_the_matching_network() {
        let networks = make_networks(
            &[(b"MySSID", b"MyPass"), (b"OtherSSID", b"OtherPass")],
            false,
        );
        let mut buf = [0u8; MAX_CREDS_SIZE];

        // An existing network is looked up by id.
        let creds = TestMgr::creds(&networks, b"MySSID", &mut buf).unwrap();
        match creds {
            WirelessCreds::Wifi { ssid, pass } => {
                assert_eq!(ssid, b"MySSID");
                assert_eq!(pass, b"MyPass");
            }
            _ => panic!("Expected WiFi creds"),
        }

        let err = TestMgr::creds(&networks, b"NonExistent", &mut buf).unwrap_err();
        assert_eq!(err.code(), NetworksErrorCode::NetworkIdNotFound);
    }

    #[test]
    fn connect_once_connects_to_named_network() {
        let mut networks = WifiNetworks::<4>::new();
        Networks::add_or_update(
            &mut networks,
            &WirelessCreds::Wifi {
                ssid: b"MySSID",
                pass: b"MyPass",
            },
        )
        .unwrap();
        let net_ctl = FakeNetCtl::new();
        let mut buf = [0u8; MAX_CREDS_SIZE];

        block_on(async {
            assert!(connect_once(&mut networks, &net_ctl, b"MySSID", &mut buf)
                .await
                .is_ok());
        });

        assert!(net_ctl.connected.lock(|v| *v));
    }

    #[test]
    fn connect_once_fails_for_an_unknown_network() {
        let mut networks = WifiNetworks::<4>::new();
        let net_ctl = FakeNetCtl::new();
        let mut buf = [0u8; MAX_CREDS_SIZE];

        block_on(async {
            // No matching network -> a deferred connect can't proceed.
            let err = connect_once(&mut networks, &net_ctl, b"MySSID", &mut buf)
                .await
                .unwrap_err();
            assert_eq!(err.code(), NetCtlErrorCode::Other);
        });
    }
}
