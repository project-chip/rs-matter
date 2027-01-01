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

//! A GATT Peripheral implementation using the BlueZ GATT stack over dBus.

use core::iter::once;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

use alloc::sync::Arc;

use std::collections::HashMap;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixDatagram;

use async_channel::{Receiver, Sender};
use async_io::Async;

use futures_lite::StreamExt;

use uuid::Uuid;

use zbus::fdo::{ObjectManager, ObjectManagerProxy};
use zbus::names::OwnedInterfaceName;
use zbus::object_server::Interface;
use zbus::zvariant::{ObjectPath, OwnedFd, OwnedObjectPath, OwnedValue, Value};
use zbus::{interface, Connection};

use crate::network::btp::Btp;
use crate::network::mdns::CommissionableFilter;
use crate::network::BtAddr;
use crate::network::{NetworkError, NetworkErrorCode};
use crate::utils::futures::{select, select3, Coalesce, Either};
use crate::utils::storage;
use crate::utils::timers::{Duration, Instant, Timer};
use crate::utils::zbus_proxies::bluez::adapter::AdapterProxy;
use crate::utils::zbus_proxies::bluez::device::DeviceProxy;
use crate::utils::zbus_proxies::bluez::gatt_characteristic::GattCharacteristicProxy;
use crate::utils::zbus_proxies::bluez::gatt_manager::GattManagerProxy;
use crate::utils::zbus_proxies::bluez::le_advertising_manager::LEAdvertisingManagerProxy;

use super::{AdvData, C1_CHARACTERISTIC_UUID, C2_CHARACTERISTIC_UUID, MATTER_BLE_SERVICE_UUID};

const BLUEZ_MATTER_BLE_SERVICE_UUID: Uuid = Uuid::from_u128(MATTER_BLE_SERVICE_UUID);
const BLUEZ_MATTER_C1_CHARACTERISTIC_UUID: Uuid = Uuid::from_u128(C1_CHARACTERISTIC_UUID);
const BLUEZ_MATTER_C2_CHARACTERISTIC_UUID: Uuid = Uuid::from_u128(C2_CHARACTERISTIC_UUID);
const BLUEZ_PATH_PREFIX: &str = "/org/projectchip/rs_matter/bluez";

/// The default amount of time [`run_central`] will scan for a matching
/// commissionable advertisement before giving up.
pub const DEFAULT_SCAN_TIMEOUT_SECS: u16 = 60;

/// How often [`scan`] re-reads BlueZ's object tree looking for a matching device.
/// See the note in [`scan`] on why this polls, and on the cost per tick.
const SCAN_POLL_INTERVAL_MS: u64 = 1000;

/// How many times [`run_central`] will attempt the initial GATT connection before
/// giving up, and how long it waits between attempts.
///
/// A connect issued right after discovery has stopped can lose a race with BlueZ
/// still tearing the scan down, which surfaces as
/// `org.bluez.Error.Failed: le-connection-abort-by-local`. The device was just seen
/// advertising, so a connect failure here is almost always transient - a short,
/// bounded retry turns it into a non-event instead of a failed commission.
const CONNECT_ATTEMPTS: u8 = 4;
const CONNECT_RETRY_DELAY_MS: u64 = 500;

/// Build a `Device1` proxy bound to a specific device object path.
///
/// The BlueZ proxies are declared with `assume_defaults = true`, so their
/// `new(connection)` constructor bakes in a default path; to target a specific
/// object we go through the proxy builder.
async fn device_proxy<'a>(
    connection: &'a Connection,
    path: &OwnedObjectPath,
) -> Result<DeviceProxy<'a>, NetworkError> {
    // These proxies are `assume_defaults = true` (no `default_service`), so the
    // destination defaults to the interface name (`org.bluez.Device1`) unless we
    // set it explicitly - it must be `org.bluez`.
    Ok(DeviceProxy::builder(connection)
        .destination("org.bluez")?
        .path(path.clone())?
        .build()
        .await?)
}

/// Read an interface's `UUID` property straight out of a `GetManagedObjects` reply.
///
/// That reply already carries every property of every interface, so asking BlueZ
/// again - a proxy plus a D-Bus round-trip per object - would be pure overhead when
/// all we want is to find the objects we care about. Returns `None` if the object
/// does not implement `iface`, or has no readable `UUID`.
fn iface_uuid(
    interfaces: &HashMap<OwnedInterfaceName, HashMap<String, OwnedValue>>,
    iface: &str,
) -> Option<String> {
    let uuid = interfaces.get(iface)?.get("UUID")?;

    String::try_from(uuid.clone()).ok()
}

/// Build a `GattCharacteristic1` proxy bound to a specific object path.
async fn gatt_characteristic_proxy<'a>(
    connection: &'a Connection,
    path: &OwnedObjectPath,
) -> Result<GattCharacteristicProxy<'a>, NetworkError> {
    Ok(GattCharacteristicProxy::builder(connection)
        .destination("org.bluez")?
        .path(path.clone())?
        .build()
        .await?)
}

pub async fn run_peripheral(
    connection: &Connection,
    adapter_name: Option<&str>,
    service_name: &str,
    service_adv_data: &AdvData,
    btp: &Btp,
) -> Result<(), NetworkError> {
    let adapter_path = adapter_path(connection, adapter_name).await?;

    let adapter = AdapterProxy::new(connection, adapter_path.as_ref()).await?;
    adapter.set_powered(true).await?;

    // Register a "NoInputNoOutput" agent that will accept all incoming requests.
    // TODO
    // let _handle = bluez.register_agent(Agent::default()).await?;

    let (write_sender, write_receiver) = async_channel::bounded(1);
    let (notify_sender, notify_receiver) = async_channel::bounded(1);

    let notifier_created = Arc::new(AtomicBool::new(false));

    let mut app = AppReg::new(
        connection,
        service_name,
        service_adv_data,
        adapter_path.as_ref(),
        write_sender,
        notify_sender,
        notifier_created.clone(),
    )
    .await?;

    info!(
        "Serving Matter GATT BTP service on Bluetooth adapter {}",
        adapter_path
    );

    loop {
        info!(
            "Advertising Matter GATT BTP service on Bluetooth adapter {}",
            adapter_path,
        );

        app.start_adv().await?;

        let notifier = notify_receiver.recv().await.unwrap();

        app.stop_adv().await?;

        btp.reset();

        select3(
            wait_complete(btp, &notifier),
            process_write(btp, &write_receiver),
            process_indicate(btp, None, &notifier, &mut [0; 512]),
        )
        .coalesce()
        .await?;

        notifier_created.store(false, Ordering::SeqCst);
    }
}

/// Run the GATT central (Commissioner-side) BTP transport using the BlueZ GATT stack over dBus.
///
/// This is the connect-and-pump half of the Controller / Commissioner role (the discovery half is
/// [`scan`]). Given the Bluetooth address of a commissionable device (as returned by [`scan`]), it:
/// - Connects to the device as a GATT Central and discovers the Matter GATT service, together with
///   its `C1` (write) and `C2` (indicate) characteristics.
/// - Subscribes to `C2` indications, feeding them into [`Btp::process_incoming`], and writes the
///   BTP output from [`Btp::process_outgoing`] to `C1` (as an acknowledged GATT Write Request).
/// - Drives `btp` in the initiator role (it calls [`Btp::set_initiator`] with `true`), so the
///   BTP handshake is started by us.
///
/// The caller passes commissioning requests to the device as `Address::Btp(addr)` while
/// `matter.run(.., &btp, &btp, ..)` pumps the transport (i.e. `run_central` is `select`-ed against
/// `matter.run`).
///
/// This function returns once the peer disconnects, the session times out, or an error occurs.
/// It does not loop / reconnect - a Commissioner establishes one BTP session for the duration of
/// commissioning.
///
/// `addr` must belong to a device that BlueZ already knows about (i.e. one that has been discovered
/// at least once - typically via a preceding [`scan`] on the same adapter). Otherwise BlueZ has no
/// object for it and the connect fails.
///
/// # Arguments
/// - `connection`: The dBus (system-bus) connection to BlueZ.
/// - `adapter_name`: The Bluetooth adapter to use. If `None`, the first suitable adapter is used.
///   It must be the same adapter the device was discovered on.
/// - `addr`: The Bluetooth address of the device to connect to (from [`scan`]).
/// - `btp`: The BTP session to drive.
pub async fn run_central(
    connection: &Connection,
    adapter_name: Option<&str>,
    addr: BtAddr,
    btp: &Btp,
) -> Result<(), NetworkError> {
    let adapter_path = adapter_path_for_central(connection, adapter_name).await?;

    let adapter = AdapterProxy::new(connection, adapter_path.as_ref()).await?;
    adapter.set_powered(true).await?;

    // BlueZ device object paths are a deterministic function of the adapter path and the peer MAC:
    // `<adapter_path>/dev_AA_BB_CC_DD_EE_FF`.
    let device_path = device_path_for(&adapter_path, addr)?;

    info!(
        "Connecting to commissionable device {} ({})",
        device_path, addr
    );

    let device = device_proxy(connection, &device_path).await?;

    connect_with_retry(&device).await?;

    wait_services_resolved(&device).await?;

    // Discover the Matter GATT service and its C1/C2 characteristics.
    let (c1, c2) = discover_matter_characteristics(connection, &device_path).await?;

    // The negotiated ATT MTU, as reported by BlueZ on the characteristic. It may be `0`/unknown
    // on older BlueZ; in that case the BTP handshake falls back to the minimum MTU.
    let gatt_mtu = c1.mtu().await.ok().filter(|mtu| *mtu > 0);

    debug!(
        "Discovered Matter GATT characteristics C1/C2, ATT MTU: {:?}",
        gatt_mtu
    );

    // The peripheral prepares its capabilities response after the C1 write,
    // then sends it when we subscribe to C2. Subscribe-first loses that trigger
    // on devices using the Matter SDK's BLEEndPoint implementation.
    btp.set_initiator(true);
    let mut buf = [0; 512];
    let len = btp.process_outgoing(gatt_mtu, &mut buf)?;
    if len == 0 {
        // Something else drives `btp` already, and it serves one session at a time
        return Err(NetworkErrorCode::ResourceExhausted.into());
    }
    write_c1(&c1, &buf[..len], 1).await?;

    // Install the local signal receiver before the subscription can provoke
    // an immediate response. Do not reset BTP here: callers may have queued SDUs.
    let mut value_changed = c2.receive_value_changed().await;
    info!("C1 handshake acknowledged; subscribing to C2 indications");
    c2.start_notify().await?;
    info!("C2 indication subscription completed; waiting for BTP response");

    let result = select3(
        wait_central_complete(btp, &device_path, connection),
        process_c2_indications(btp, addr, gatt_mtu, &mut value_changed),
        process_c1_writes(btp, gatt_mtu, &c1, &mut [0; 512]),
    )
    .coalesce()
    .await;

    // Best-effort teardown so a subsequent commissioning attempt starts clean.
    let _ = c2.stop_notify().await;

    result
}

/// Scan BLE advertisements for commissionable Matter devices and report each match to `on_found`.
///
/// This is the discovery half of the Controller / Commissioner role (the connect half is
/// [`run_central`]) - the BLE analogue of an mDNS commissionable browse. It puts the adapter into
/// LE discovery (the Matter service UUID is matched per-device from the advertised service data,
/// not via a discovery filter - see the note in the body), and for every discovered device whose
/// advertised service data both parses as a commissionable Matter advertisement and matches
/// `filter`, it invokes `on_found(addr, &adv)`.
///
/// `on_found` decides when to stop: returning `Some(value)` stops the scan and makes `scan` return
/// `Ok(value)`; returning `None` keeps scanning. Each matching device is reported at most once. If
/// the timeout elapses with no accepted match, `scan` returns `Err(NotFound)`.
///
/// The common "connect to the first match" case is simply:
///
/// ```ignore
/// let addr = scan(&conn, None, &filter, None, |addr, _adv| Some(addr)).await?;
/// run_central(&conn, None, addr, &btp).await?;
/// ```
///
/// # Arguments
/// - `connection`: The dBus (system-bus) connection to BlueZ.
/// - `adapter_name`: The Bluetooth adapter to use. If `None`, the first suitable adapter is used.
/// - `filter`: The commissionable-device filter to match advertisements against. An empty filter
///   matches every commissionable Matter device seen.
/// - `scan_timeout`: How long to scan before giving up. If `None`, [`DEFAULT_SCAN_TIMEOUT_SECS`].
/// - `on_found`: Callback invoked for each newly-matched device; returning `Some` stops the scan.
pub async fn scan<F, R>(
    connection: &Connection,
    adapter_name: Option<&str>,
    filter: &CommissionableFilter,
    scan_timeout: Option<u16>,
    mut on_found: F,
) -> Result<R, NetworkError>
where
    F: FnMut(BtAddr, &AdvData) -> Option<R>,
{
    let adapter_path = adapter_path_for_central(connection, adapter_name).await?;

    let adapter = AdapterProxy::new(connection, adapter_path.as_ref()).await?;
    adapter.set_powered(true).await?;

    info!(
        "Scanning for a commissionable Matter device on Bluetooth adapter {} (filter: {:?})",
        adapter_path, filter
    );

    // Constrain discovery to LE, so BlueZ populates `Device1.ServiceData` for advertising devices.
    //
    // Note: we deliberately do NOT set a `UUIDs` service-UUID filter here. In
    // practice, passing `UUIDs` to `SetDiscoveryFilter` over this D-Bus binding
    // leaves the adapter's `Discovering` property `false` (BlueZ accepts the call
    // but never actually starts scanning), so no advertisements ever arrive. We
    // instead filter to the Matter service UUID in `report_matching_devices` when
    // we inspect each device's advertised service data - which we have to do
    // anyway to parse the advertisement.
    let transport = Value::from("le");
    let mut discovery_filter: HashMap<&str, &Value<'_>> = HashMap::new();
    discovery_filter.insert("Transport", &transport);

    adapter.set_discovery_filter(discovery_filter).await?;
    adapter.start_discovery().await?;

    // Poll the object tree for matching devices.
    //
    // Polling - rather than subscribing to `InterfacesAdded` - is a deliberate
    // simplification: a device that BlueZ *already* knows about emits no
    // `InterfacesAdded` at all, and its advertised service data arrives later as a
    // `PropertiesChanged` on the existing object, so a signal-driven scanner has to
    // merge both streams to be correct. Re-reading the tree handles all of it
    // uniformly.
    //
    // The cost is a `GetManagedObjects` per tick, which serializes BlueZ's whole
    // object tree (~13 KB / ~6 ms on a typical desktop, but it grows with the number
    // of known devices). Hence `SCAN_POLL_INTERVAL_MS` is a compromise: frequent
    // enough that discovery still feels instant next to a multi-second commissioning
    // flow, infrequent enough not to churn D-Bus for the length of the scan.
    let om = ObjectManagerProxy::new(connection, "org.bluez", "/").await?;

    let deadline = Instant::now()
        + Duration::from_secs(scan_timeout.unwrap_or(DEFAULT_SCAN_TIMEOUT_SECS) as u64);

    // Devices already reported to `on_found`, so we report each at most once.
    let mut reported: storage::Vec<BtAddr, 16> = storage::Vec::new();

    // NOTE: the polling loop is wrapped so that discovery is stopped on *every* way
    // out, errors included. A leaked discovery does more than waste power: BlueZ
    // fails a connect that races an active discovery with
    // `le-connection-abort-by-local`, so it would break the very next
    // `run_central`.
    let outcome: Result<Option<R>, NetworkError> = async {
        loop {
            if let Some(result) =
                report_matching_devices(&om, &adapter_path, filter, &mut reported, &mut on_found)
                    .await?
            {
                return Ok(Some(result));
            }

            if Instant::now() >= deadline {
                return Ok(None);
            }

            Timer::after(Duration::from_millis(SCAN_POLL_INTERVAL_MS)).await;
        }
    }
    .await;

    // Stop discovery (best-effort) before returning.
    let _ = adapter.stop_discovery().await;

    let outcome = outcome?;

    outcome.ok_or_else(|| {
        warn!(
            "No commissionable Matter device matching the filter was found within the scan timeout"
        );
        NetworkErrorCode::NotFound.into()
    })
}

/// Feed C2 indications (BlueZ surfaces them as `Value` property changes) into the BTP session.
async fn process_c2_indications(
    btp: &Btp,
    peer_addr: BtAddr,
    gatt_mtu: Option<u16>,
    value_changed: &mut zbus::proxy::PropertyStream<'_, Vec<u8>>,
) -> Result<(), NetworkError> {
    while let Some(change) = value_changed.next().await {
        let value = change.get().await?;

        // BlueZ emits the characteristic's *current* `Value` as the first property
        // change right after `start_notify()`, before any real indication has
        // arrived: empty on a fresh device object, else the last value of an
        // earlier session, which the BTP session skips as it comes before the
        // handshake response. It also may re-deliver an unchanged value. An empty
        // payload is never a valid BTP frame, so skip it rather than feeding it
        // to the BTP layer (which would reject it as invalid).
        if value.is_empty() {
            continue;
        }

        trace!(
            "Received C2 indication from peer {}: {:?}",
            peer_addr,
            value
        );

        info!(
            "C2 indication received from {}: {}B",
            peer_addr,
            value.len()
        );
        match btp.process_incoming(gatt_mtu, peer_addr, &value) {
            Ok(()) => debug!("C2 indication accepted by BTP: {}B", value.len()),
            Err(error) => {
                warn!(
                    "C2 indication rejected by BTP: {}B, error code {:?}",
                    value.len(),
                    error.code()
                );
                return Err(error);
            }
        }
    }

    // The property stream ended - treat as a disconnect.
    Ok(())
}

// Report an in-flight write even when the caller's PASE deadline cancels the
// central future. Never record the frame bytes or the raw D-Bus error body.
struct C1WriteDiagnostic {
    frame: usize,
    len: usize,
    started: Instant,
    completed: bool,
}

impl Drop for C1WriteDiagnostic {
    fn drop(&mut self) {
        if !self.completed {
            warn!(
                "C1 write cancelled while awaiting GATT response: frame {}, {}B, elapsed {}ms",
                self.frame,
                self.len,
                self.started.elapsed().as_millis()
            );
        }
    }
}

/// Drive BTP output and write it to characteristic `C1` (as a GATT Write Request).
async fn process_c1_writes(
    btp: &Btp,
    gatt_mtu: Option<u16>,
    c1: &GattCharacteristicProxy<'_>,
    buf: &mut [u8],
) -> Result<(), NetworkError> {
    let mut frame = 1; // The capabilities request was already written.
    loop {
        let len = btp.process_outgoing(gatt_mtu, buf)?;
        if len > 0 {
            frame += 1;
            write_c1(c1, &buf[..len], frame).await?;
        } else {
            btp.wait_outgoing().await;
        }
    }
}

/// Await the ATT Write Response for every C1 frame, including the handshake.
async fn write_c1(
    c1: &GattCharacteristicProxy<'_>,
    value: &[u8],
    frame: usize,
) -> Result<(), NetworkError> {
    // Acknowledged Write Requests pace segments and are required by Matter.
    let mut options = HashMap::new();
    let write_type = Value::from("request");
    options.insert("type", &write_type);

    trace!("Writing to C1: {:?}", value);
    let len = value.len();
    let mut diagnostic = C1WriteDiagnostic {
        frame,
        len,
        started: Instant::now(),
        completed: false,
    };
    trace!("C1 write requested: frame {}, {}B", frame, len);
    let result = c1.write_value(value, options).await;
    diagnostic.completed = true;
    match result {
        Ok(()) => {
            trace!(
                "C1 write completed: frame {}, {}B, elapsed {}ms",
                frame,
                len,
                diagnostic.started.elapsed().as_millis()
            );
            Ok(())
        }
        Err(error) => {
            let error: NetworkError = error.into();
            warn!(
                "C1 write failed: frame {}, {}B, elapsed {}ms, error code {:?}",
                frame,
                len,
                diagnostic.started.elapsed().as_millis(),
                error.code()
            );
            Err(error)
        }
    }
}

/// Wait for the BTP session to complete because it timed out (no data from the peer for the BTP
/// idle timeout).
///
/// We deliberately do NOT also race a `Connected == false` watch here. BlueZ can briefly report a
/// device as not-connected during a busy session (e.g. an LE connection-parameter update right
/// after PASE), which would spuriously abort commissioning. A genuine disconnect surfaces promptly
/// as an error from the `C1` write / `C2` notify paths instead, and a truly idle session is caught
/// by the BTP timeout below.
async fn wait_central_complete(
    btp: &Btp,
    _device_path: &OwnedObjectPath,
    _connection: &Connection,
) -> Result<(), NetworkError> {
    btp.wait_timeout().await;
    info!("Timeout while waiting for data from the peer");

    Ok(())
}

/// Look through the BlueZ object tree for `Device1` objects on `adapter_path` whose advertised
/// Matter service data both parses and matches `filter`, and report each not-yet-reported one to
/// `on_found`. Returns `Some(result)` as soon as `on_found` returns `Some` (stopping the scan).
async fn report_matching_devices<F, R>(
    om: &ObjectManagerProxy<'_>,
    adapter_path: &OwnedObjectPath,
    filter: &CommissionableFilter,
    reported: &mut storage::Vec<BtAddr, 16>,
    on_found: &mut F,
) -> Result<Option<R>, NetworkError>
where
    F: FnMut(BtAddr, &AdvData) -> Option<R>,
{
    let matter_uuid = BLUEZ_MATTER_BLE_SERVICE_UUID.to_string();

    let objects = om.get_managed_objects().await?;

    for (path, interfaces) in objects {
        let Some(device) = interfaces.get("org.bluez.Device1") else {
            continue;
        };

        // Only consider devices on our adapter.
        if !path.as_str().starts_with(adapter_path.as_str()) {
            continue;
        }

        // Pull the advertised service data (a `UUID -> bytes` map) and look for the Matter one.
        let Some(service_data) = device.get("ServiceData") else {
            continue;
        };

        let Ok(service_data) = <HashMap<String, OwnedValue>>::try_from(service_data.clone()) else {
            continue;
        };

        let Some(matter_data) = service_data
            .iter()
            .find(|(uuid, _)| uuid.eq_ignore_ascii_case(&matter_uuid))
            .map(|(_, data)| data)
        else {
            continue;
        };

        let Ok(bytes) = <Vec<u8>>::try_from(matter_data.clone()) else {
            continue;
        };

        let Some(adv) = AdvData::parse_service_data(&bytes) else {
            continue;
        };

        if !adv.matches(filter) {
            continue;
        }

        let Ok(addr) = bt_addr_from_device_path(&path.as_ref()) else {
            continue;
        };

        // Report each matching device at most once.
        if reported.contains(&addr) {
            continue;
        }

        // If the dedup buffer is full we simply stop deduplicating (and may re-report); never drop
        // an actual match on the floor.
        let _ = reported.push(addr);

        debug!(
            "Matched commissionable device {} ({}) (adv: {:?})",
            path, addr, adv
        );

        if let Some(result) = on_found(addr, &adv) {
            return Ok(Some(result));
        }
    }

    Ok(None)
}

/// Construct the BlueZ `Device1` object path for a peer MAC on the given adapter:
/// `<adapter_path>/dev_AA_BB_CC_DD_EE_FF`. This is the inverse of [`bt_addr_from_device_path`].
fn device_path_for(
    adapter_path: &OwnedObjectPath,
    addr: BtAddr,
) -> Result<OwnedObjectPath, NetworkError> {
    let [a, b, c, d, e, f] = addr.0;
    let path = format!(
        "{}/dev_{:02X}_{:02X}_{:02X}_{:02X}_{:02X}_{:02X}",
        adapter_path.as_str(),
        a,
        b,
        c,
        d,
        e,
        f
    );

    Ok(path.try_into()?)
}

/// Connect to the device, retrying a bounded number of times on transient failures
/// (notably `le-connection-abort-by-local`; see [`CONNECT_ATTEMPTS`]).
async fn connect_with_retry(device: &DeviceProxy<'_>) -> Result<(), NetworkError> {
    for attempt in 1..=CONNECT_ATTEMPTS {
        match device.connect().await {
            Ok(()) => return Ok(()),
            Err(e) if attempt < CONNECT_ATTEMPTS => {
                warn!(
                    "Connect attempt {}/{} failed ({:?}); retrying",
                    attempt, CONNECT_ATTEMPTS, e
                );
                Timer::after(Duration::from_millis(CONNECT_RETRY_DELAY_MS)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }

    // Unreachable: the last attempt either returns `Ok` or the `Err` arm above.
    Err(NetworkErrorCode::NoNetworkInterface.into())
}

/// Wait until the device reports that its GATT services have been resolved.
async fn wait_services_resolved(device: &DeviceProxy<'_>) -> Result<(), NetworkError> {
    if device.services_resolved().await.unwrap_or(false) {
        return Ok(());
    }

    let mut resolved_changed = device.receive_services_resolved_changed().await;

    while let Some(change) = resolved_changed.next().await {
        if change.get().await.unwrap_or(false) {
            break;
        }
    }

    Ok(())
}

/// Find the `C1` (write) and `C2` (indicate) characteristics of the Matter GATT service on the
/// connected device.
async fn discover_matter_characteristics<'a>(
    connection: &'a Connection,
    device_path: &OwnedObjectPath,
) -> Result<(GattCharacteristicProxy<'a>, GattCharacteristicProxy<'a>), NetworkError> {
    let om = ObjectManagerProxy::new(connection, "org.bluez", "/").await?;
    let objects = om.get_managed_objects().await?;

    let matter_service_uuid = BLUEZ_MATTER_BLE_SERVICE_UUID.to_string();

    // Find the Matter GATT service under this device.
    let mut service_path: Option<OwnedObjectPath> = None;
    for (path, interfaces) in &objects {
        if !path.as_str().starts_with(device_path.as_str()) {
            continue;
        }

        let Some(uuid) = iface_uuid(interfaces, "org.bluez.GattService1") else {
            continue;
        };

        if uuid.eq_ignore_ascii_case(&matter_service_uuid) {
            service_path = Some(path.clone());
            break;
        }
    }

    let service_path = service_path.ok_or_else(|| {
        warn!("The connected device does not expose the Matter GATT service");
        NetworkError::from(NetworkErrorCode::NotFound)
    })?;

    // Find C1 and C2 under the service.
    let mut c1: Option<GattCharacteristicProxy<'a>> = None;
    let mut c2: Option<GattCharacteristicProxy<'a>> = None;

    let c1_uuid = BLUEZ_MATTER_C1_CHARACTERISTIC_UUID.to_string();
    let c2_uuid = BLUEZ_MATTER_C2_CHARACTERISTIC_UUID.to_string();

    for (path, interfaces) in &objects {
        if !path.as_str().starts_with(service_path.as_str()) {
            continue;
        }

        let Some(uuid) = iface_uuid(interfaces, "org.bluez.GattCharacteristic1") else {
            continue;
        };

        // Only the two characteristics we actually use are worth a proxy.
        if uuid.eq_ignore_ascii_case(&c1_uuid) {
            c1 = Some(gatt_characteristic_proxy(connection, path).await?);
        } else if uuid.eq_ignore_ascii_case(&c2_uuid) {
            c2 = Some(gatt_characteristic_proxy(connection, path).await?);
        }
    }

    let c1 = c1.ok_or_else(|| {
        warn!("The Matter GATT service is missing the C1 characteristic");
        NetworkError::from(NetworkErrorCode::NotFound)
    })?;
    let c2 = c2.ok_or_else(|| {
        warn!("The Matter GATT service is missing the C2 characteristic");
        NetworkError::from(NetworkErrorCode::NotFound)
    })?;

    Ok((c1, c2))
}

/// Extract a [`BtAddr`] from a BlueZ device object path of the form
/// `/org/bluez/<adapter>/dev_XX_XX_XX_XX_XX_XX`.
fn bt_addr_from_device_path(path: &ObjectPath<'_>) -> Result<BtAddr, NetworkError> {
    let bt_addr_str = path
        .as_str()
        .rsplit('/')
        .next()
        .and_then(|last| last.strip_prefix("dev_"))
        .ok_or(NetworkErrorCode::InvalidData)?;

    let bt_addr = bt_addr_str
        .split('_')
        .map(|s| {
            u8::from_str_radix(s, 16).map_err(|_| NetworkError::from(NetworkErrorCode::InvalidData))
        })
        .collect::<Result<storage::Vec<_, 6>, _>>()?;

    bt_addr
        .into_array()
        .map(BtAddr)
        .map_err(|_| NetworkErrorCode::InvalidData.into())
}

/// Get the path to a Bluetooth adapter suitable for the Central role.
///
/// Unlike the Peripheral role (which needs `GattManager1` + `LEAdvertisingManager1`), the Central
/// role only needs an `Adapter1`.
async fn adapter_path_for_central(
    connection: &Connection,
    adapter_name: Option<&str>,
) -> Result<OwnedObjectPath, NetworkError> {
    let om = ObjectManagerProxy::new(connection, "org.bluez", "/").await?;

    let objects = om.get_managed_objects().await?;

    objects
        .into_iter()
        .find(|(path, interfaces)| {
            if interfaces.contains_key("org.bluez.Adapter1") {
                adapter_name
                    .map(|adapter_name| path.as_str().split('/').next_back() == Some(adapter_name))
                    .unwrap_or(true)
            } else {
                false
            }
        })
        .map(|(path, _)| path)
        .ok_or_else(|| NetworkErrorCode::NoNetworkInterface.into())
}

/// Process incoming writes on characteristic `C1` and pass them to the BTP session for processing.
async fn process_write(
    btp: &Btp,
    receiver: &Receiver<(u16, BtAddr, Vec<u8>)>,
) -> Result<(), NetworkError> {
    while let Ok((mtu, addr, value)) = receiver.recv().await {
        btp.process_incoming(Some(mtu), addr, &value)?;
    }

    Ok(())
}

/// Indicate new data on characteristic `C2` to a remote peer.
async fn process_indicate(
    btp: &Btp,
    gatt_mtu: Option<u16>,
    notifier: &Async<UnixDatagram>,
    buf: &mut [u8],
) -> Result<(), NetworkError> {
    loop {
        let len = btp.process_outgoing(gatt_mtu, buf)?;

        if len > 0 {
            notifier.send(&buf[..len]).await?;

            trace!("Sent indication to peer: {:?}", &buf[..len]);

            // The indication confirmation, if the peer's BlueZ sends one over
            // this socket, is consumed by `wait_complete` - it is the only
            // reader of the notifier, so that the two cannot race for it.
        } else {
            btp.wait_outgoing().await;
        }
    }
}

/// Listen for unsubscription from characteristic `C2` as well as for session connection timeout.
///
/// Doubles as the sole reader of the notifier socket, because the socket carries
/// two different things and telling them apart is the point:
/// - end-of-file, i.e. the peer unsubscribed from `C2` and the session is over;
/// - a one-byte indication confirmation. BlueZ >= 5.80 delivers it here, whereas
///   BlueZ <= 5.73 delivered it as a D-Bus `Confirm` call and never writes to
///   this socket at all. Treating readability alone as an unsubscription
///   therefore drops the session on the first indication against a newer BlueZ.
async fn wait_complete(btp: &Btp, notifier: &Async<UnixDatagram>) -> Result<(), NetworkError> {
    let mut confirmation = [0; 1];

    loop {
        let result = select(
            notifier.read_with(|socket| socket.recv(&mut confirmation)),
            btp.wait_timeout(),
        )
        .await;

        match result {
            Either::First(Ok(0)) => {
                info!("Peer unsubscribed");
                break;
            }
            Either::First(Ok(_)) => {
                if confirmation[0] != 1 {
                    warn!(
                        "Unexpected indication confirmation from peer: {}",
                        confirmation[0]
                    );
                }
            }
            Either::First(Err(err)) => return Err(err.into()),
            Either::Second(_) => {
                info!("Timeout while waiting for data from the peer");
                break;
            }
        }
    }

    Ok(())
}

/// Get the path to the Bluetooth adapter designated by `adapter_name`,
/// or the first available adapter if `adapter_name` is `None`.
async fn adapter_path(
    connection: &Connection,
    adapter_name: Option<&str>,
) -> Result<OwnedObjectPath, NetworkError> {
    let om = ObjectManagerProxy::new(connection, "org.bluez", "/").await?;

    let objects = om.get_managed_objects().await?;

    let adapter_path = objects
        .into_iter()
        .find(|(path, interfaces)| {
            if interfaces.contains_key("org.bluez.GattManager1")
                && interfaces.contains_key("org.bluez.Adapter1")
                && interfaces.contains_key("org.bluez.LEAdvertisingManager1")
            {
                adapter_name
                    .map(|adapter_name| path.as_str().split('/').next_back() == Some(adapter_name))
                    .unwrap_or(true)
            } else {
                false
            }
        })
        .map(|(path, _)| path);

    adapter_path.ok_or_else(|| NetworkErrorCode::NoNetworkInterface.into())
}

/// Add a new peer.
///
/// Arguments:
/// - `peer_addr`: The address of the peer to add.
fn create_socket(
    _peer_addr: BtAddr,
) -> zbus::fdo::Result<(Async<UnixDatagram>, std::os::fd::OwnedFd)> {
    let (local, remote) = uds_pair()
        .map_err(|e| zbus::fdo::Error::Failed(format!("Failed to create UDS pair: {}", e)))?;

    Ok((
        local,
        remote
            .into_inner()
            .map_err(|e| {
                zbus::fdo::Error::Failed(format!("Failed to convert UDS to OwnedFd: {}", e))
            })?
            .into(),
    ))
}

// Why is this method necessary (copied from `bluer`)?
// Why not just `let (local, remote) = Async::<UnixDatagram>::pair()`?
// Because using the Rust STD pair method creates the UDS pair with the `SOCK_DGRAM` type,
// which is not what we want. We need the `SOCK_SEQPACKET` type, which is what BlueZ apparently requires.
// (Otherwise we can't monitor the socket with the `readable()` method, which is used to detect peer disconnections.)
fn uds_pair() -> std::io::Result<(Async<UnixDatagram>, Async<UnixDatagram>)> {
    let mut sv: [RawFd; 2] = [0; 2];

    if unsafe {
        libc::socketpair(
            libc::AF_LOCAL,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error());
    }

    let [fd1, fd2] = sv;

    let local = Async::new(unsafe { UnixDatagram::from_raw_fd(fd1) })?;
    let remote = Async::new(unsafe { UnixDatagram::from_raw_fd(fd2) })?;

    Ok((local, remote))
}

/// A dBus object representing the Matter BLE advertisement.
struct AdObj {
    name: String,
    service_data: Vec<u8>,
}

impl AdObj {
    /// Create a new instance of the `AdObj` type.
    fn new(name: &str, data: &AdvData) -> Self {
        Self {
            name: name.to_string(),
            service_data: data.service_payload_iter().collect(),
        }
    }
}

#[interface(name = "org.bluez.LEAdvertisement1")]
impl AdObj {
    #[zbus(property)]
    pub fn local_name(&self) -> &str {
        &self.name
    }

    #[zbus(property, name = "Type")]
    pub fn adv_type(&self) -> &str {
        "peripheral"
    }

    #[zbus(property)]
    pub fn discoverable(&self) -> bool {
        true
    }

    #[zbus(property, name = "ServiceUUIDs")]
    pub fn service_uuids(&self) -> Vec<String> {
        vec![BLUEZ_MATTER_BLE_SERVICE_UUID.to_string()]
    }

    #[zbus(property)]
    pub fn service_data(&self) -> HashMap<String, OwnedValue> {
        once((
            BLUEZ_MATTER_BLE_SERVICE_UUID.to_string(),
            unwrap!(Value::Array(self.service_data.as_slice().into()).try_to_owned()),
        ))
        .collect()
    }
}

/// A dBus object representing the Matter BLE GATT service.
struct ServiceObj;

impl ServiceObj {
    /// Extract the `mtu` value from the provided dictionary
    fn dict_mtu(dict: &HashMap<&str, Value<'_>>) -> zbus::fdo::Result<u16> {
        let mtu = dict
            .get("mtu")
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs("`mtu` not present in dict".into()))?;

        mtu.try_into().map_err(|_| {
            zbus::fdo::Error::InvalidArgs(format!("`mtu` is not a valid u16: {}", mtu))
        })
    }

    /// Extract the peer address value from the provided dictionary
    fn dict_peer_addr(dict: &HashMap<&str, Value<'_>>) -> zbus::fdo::Result<BtAddr> {
        let device = dict
            .get("device")
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs("`device` not present in dict".into()))?;

        Self::peer_addr(&device.try_into().map_err(|_| {
            zbus::fdo::Error::InvalidArgs(format!("`device` is not a valid ObjectPath: {}", device))
        })?)
    }

    /// Extract the Bluetooth address from the provided object path of the peer device
    fn peer_addr(path: &ObjectPath<'_>) -> zbus::fdo::Result<BtAddr> {
        let err = || {
            zbus::fdo::Error::InvalidArgs(format!("`device` path is not valid, expected `/<adapter-path>/dev_<bt_addr_hex1>_.._<bt_addr_hex6>`: {}", path))
        };

        // Extract the BT address from the object path, which is expected to be in the format:
        // "/<adapter-path>/dev_<bt_addr>"
        // where <bt_addr> is a sequence of octets in hex separated by a '_'
        let bt_addr_str = path
            .as_str()
            .rsplit('/')
            .next()
            .ok_or_else(err)?
            .strip_prefix("dev_")
            .ok_or_else(err)?;

        let bt_addr = bt_addr_str
            .split('_')
            .map(|s| u8::from_str_radix(s, 16).map_err(|_| err()))
            .collect::<Result<storage::Vec<_, 6>, _>>()?;

        bt_addr.into_array().map(BtAddr).map_err(|_| err())
    }
}

#[interface(name = "org.bluez.GattService1")]
impl ServiceObj {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        BLUEZ_MATTER_BLE_SERVICE_UUID.to_string()
    }

    #[zbus(property)]
    fn primary(&self) -> bool {
        true
    }
}

/// A dBus object representing the Matter BLE GATT characteristics `C1`.
struct C1Obj {
    /// The path to the Matter GATT service that this characteristic belongs to
    service: OwnedObjectPath,
    /// The callback function that will be called with GATT events
    callback: Sender<(u16, BtAddr, Vec<u8>)>,
}

impl C1Obj {
    /// Create a new instance of the `C1Obj` type.
    fn new(service: OwnedObjectPath, callback: Sender<(u16, BtAddr, Vec<u8>)>) -> Self {
        Self { service, callback }
    }
}

#[interface(name = "org.bluez.GattCharacteristic1")]
impl C1Obj {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        BLUEZ_MATTER_C1_CHARACTERISTIC_UUID.to_string()
    }

    #[zbus(property)]
    fn flags(&self) -> Vec<String> {
        vec!["write".to_string()]
    }

    #[zbus(property)]
    fn service(&self) -> OwnedObjectPath {
        self.service.clone()
    }

    async fn write_value(
        &self,
        value: &[u8],
        options: HashMap<&str, Value<'_>>,
    ) -> zbus::fdo::Result<()> {
        let peer_addr = ServiceObj::dict_peer_addr(&options)?;

        trace!(
            "Received write request for C1 characteristic from peer {}: {:?}",
            peer_addr,
            value
        );

        self.callback
            .send((ServiceObj::dict_mtu(&options)?, peer_addr, value.to_vec()))
            .await
            .unwrap();

        Ok(())
    }
}

/// A dBus object representing the Matter BLE GATT characteristics `C2`.
struct C2Obj {
    /// The path to the Matter GATT service that this characteristic belongs to
    service: OwnedObjectPath,
    /// The callback function that will be called with GATT events
    callback: Sender<Async<UnixDatagram>>,
    /// Whether the notifier has been created (i.e. whether the `acquire_notify` method has been called)
    notifier_created: Arc<AtomicBool>,
}

impl C2Obj {
    /// Create a new instance of the `C2Obj` type.
    fn new(
        service: OwnedObjectPath,
        callback: Sender<Async<UnixDatagram>>,
        notifier_created: Arc<AtomicBool>,
    ) -> Self {
        Self {
            service,
            callback,
            notifier_created,
        }
    }
}

#[interface(name = "org.bluez.GattCharacteristic1")]
impl C2Obj {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        BLUEZ_MATTER_C2_CHARACTERISTIC_UUID.to_string()
    }

    #[zbus(property)]
    fn flags(&self) -> Vec<String> {
        vec!["indicate".to_string()]
    }

    #[zbus(property)]
    fn service(&self) -> OwnedObjectPath {
        self.service.clone()
    }

    #[zbus(property)]
    fn notify_acquired(&self) -> bool {
        false // Initially not acquired
    }

    async fn acquire_notify(
        &self,
        options: HashMap<&str, Value<'_>>,
    ) -> zbus::fdo::Result<(OwnedFd, u16)> {
        let peer_addr = ServiceObj::dict_peer_addr(&options)?;
        let mtu = ServiceObj::dict_mtu(&options)?;

        trace!(
            "Received acquire_notify request for C2 characteristic from peer {}",
            peer_addr
        );

        if self.notifier_created.swap(true, Ordering::SeqCst) {
            return Err(zbus::fdo::Error::Failed(
                "Notifier already created for C2 characteristic".into(),
            ));
        }

        let (socket, fd) = create_socket(peer_addr)?;

        self.callback.send(socket).await.unwrap();

        Ok((fd.into(), mtu))
    }
}

/// A type that registers our Matter BTP GATT application in the BlueZ GATT stack.
///
/// The registered application has the (Matter) service and the (Matter C1 & C2) characteristics
/// as described in the BTP protocol section of the Matter Core spec.
struct AppReg<'a> {
    /// The path to the registered GATT application
    /// We keep it around as we need to unregister the app on drop
    app_path: OwnedObjectPath,
    /// The GATT Matter app root
    /// (needs to have `ObjectManager` interface registered on it to be able to register the app in the BlueZ GATT stack)
    app: ObjReg<'a, ObjectManager>,
    /// The GATT manager proxy used to register/unregister the application
    gm: GattManagerProxy<'a>,
    /// The LEAdvertisingManager proxy used to register/unregister the advertisement
    lm: LEAdvertisingManagerProxy<'a>,
    /// The GATT Service object registration in dBus
    service: ObjReg<'a, ServiceObj>,
    /// The GATT C1 characteristic object registration in dBus
    c1: ObjReg<'a, C1Obj>,
    /// The GATT C2 characteristic object registration in dBus
    c2: ObjReg<'a, C2Obj>,
    /// The GATT Advertisement object registration in dBus
    ad: ObjReg<'a, AdObj>,
    /// Whether the app registration is deregistered or still active
    closed: bool,
}

impl<'a> AppReg<'a> {
    /// Create a new instance of the `AppReg` type.
    ///
    /// Arguments:
    /// - `conn`: The dBus connection to use for the registration.
    /// - `service_adv_name`: The name of the service to advertise.
    /// - `service_adv_data`: The advertising data to use for the service.
    /// - `adapter`: The path to the Bluetooth adapter to use for the registration.
    /// - `c1_cb`: A callback function that will be called with C1 characteristic events.
    /// - `c2_cb`: A callback function that will be called with C2 characteristic events.
    async fn new(
        conn: &'a Connection,
        service_adv_name: &str,
        service_adv_data: &AdvData,
        adapter: ObjectPath<'a>,
        c1_cb: Sender<(u16, BtAddr, Vec<u8>)>,
        c2_cb: Sender<Async<UnixDatagram>>,
        c2_notifier_created: Arc<AtomicBool>,
    ) -> Result<Self, NetworkError> {
        let app_id = Uuid::new_v4().simple().to_string();
        let app_path = Self::path_for(&app_id, "app")?;

        let app = ObjReg::new(conn, app_path.clone(), ObjectManager).await?;

        let service =
            ObjReg::new(conn, Self::path_for(&app_id, "app/service")?, ServiceObj).await?;

        let c1 = ObjReg::new(
            conn,
            Self::path_for(&app_id, "app/service/c1")?,
            C1Obj::new(service.path().into(), c1_cb),
        )
        .await?;

        let c2 = ObjReg::new(
            conn,
            Self::path_for(&app_id, "app/service/c2")?,
            C2Obj::new(service.path().into(), c2_cb, c2_notifier_created),
        )
        .await?;

        let ad = ObjReg::new(
            conn,
            Self::path_for(&app_id, "ad")?,
            AdObj::new(service_adv_name, service_adv_data),
        )
        .await?;

        let gm = GattManagerProxy::new(conn, adapter.clone()).await?;

        gm.register_application(&app_path.as_ref(), HashMap::new())
            .await?;

        let lm = LEAdvertisingManagerProxy::new(conn, adapter).await?;

        Ok(Self {
            app_path,
            app,
            gm,
            lm,
            service,
            c1,
            c2,
            ad,
            closed: false,
        })
    }

    /// Start advertising the Matter BTP service.
    async fn start_adv(&mut self) -> Result<(), NetworkError> {
        if !self.closed {
            self.lm
                .register_advertisement(&self.ad.path(), HashMap::new())
                .await?;
        }

        Ok(())
    }

    /// Stop advertising the Matter BTP service.
    async fn stop_adv(&mut self) -> Result<(), NetworkError> {
        if !self.closed {
            self.lm.unregister_advertisement(&self.ad.path()).await?;
        }

        Ok(())
    }

    /// Close (unregister) the GATT application registration.
    async fn close(&mut self) -> Result<(), NetworkError> {
        if !self.closed {
            self.stop_adv().await?;
            self.ad.deregister().await?;
            self.gm.unregister_application(&self.app_path).await?;
            self.c2.deregister().await?;
            self.c1.deregister().await?;
            self.service.deregister().await?;
            self.app.deregister().await?;
            self.closed = true;
        }

        Ok(())
    }

    /// A utility function to create the object path for an object who must live under the
    /// Matter BlueZ GATT service.
    fn path_for(app_id: &str, obj_name: &str) -> Result<OwnedObjectPath, NetworkError> {
        Ok(format!("{BLUEZ_PATH_PREFIX}/{app_id}/{obj_name}").try_into()?)
    }
}

impl Drop for AppReg<'_> {
    fn drop(&mut self) {
        futures_lite::future::block_on(self.close()).unwrap_or_else(|e| {
            error!("Failed to deregister Matter presence: {}", e);
        });
    }
}

/// A utility type that registers a dBus object in the BlueZ object server, under the Matter BlueZ dBus object tree.
struct ObjReg<'a, T>
where
    T: Interface,
{
    /// The dBus connection to use for the registration
    connection: &'a Connection,
    /// The path to the registered object
    path: OwnedObjectPath,
    /// Whether the object is registered in the dBus object server
    registered: bool,
    _t: PhantomData<fn() -> T>,
}

impl<'a, T> ObjReg<'a, T>
where
    T: Interface,
{
    /// Create a new instance of the `ObjReg` type and thus register the object in the dBus object server.
    async fn new(
        connection: &'a Connection,
        path: OwnedObjectPath,
        obj: T,
    ) -> Result<Self, NetworkError> {
        connection.object_server().at(&path, obj).await?;

        Ok(Self {
            connection,
            path,
            registered: true,
            _t: PhantomData,
        })
    }

    /// Get the path of the registered object.
    fn path(&self) -> ObjectPath<'_> {
        self.path.as_ref()
    }

    /// Deregister the object from the dBus object server.
    async fn deregister(&mut self) -> Result<(), NetworkError> {
        if self.registered {
            // Remove the object from the object server
            self.connection
                .object_server()
                .remove::<T, _>(&self.path)
                .await?;

            info!("Deregistered {}", self.path);

            self.registered = false;
        }

        Ok(())
    }
}

impl<T> Drop for ObjReg<'_, T>
where
    T: Interface,
{
    fn drop(&mut self) {
        futures_lite::future::block_on(self.deregister()).unwrap_or_else(|e| {
            error!("Failed to deregister {}: {}", self.path, e);
        });
    }
}
