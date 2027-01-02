/*
 *
 *    Copyright (c) 2026-2027 Project CHIP Authors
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

use core::future::Future;
use core::marker::PhantomData;
use core::pin::pin;

use rs_matter_crypto::Crypto;
use rs_matter_dm::clusters::gen_comm::CommPolicy;
use rs_matter_dm::clusters::gen_diag::{GenDiag, NetifDiag};
use rs_matter_dm::clusters::net_comm::{NetCtl, NetworkType};
use rs_matter_dm::clusters::wifi_diag::WifiDiag;
use rs_matter_dm::endpoints::{wifi_net_handler, wifi_no_net_comm_handler};
use rs_matter_dm::networks::wireless::{
    self, connect_once, NetCtlWithStatusImpl, NoopWirelessNetCtl, MAX_CREDS_SIZE,
};
use rs_matter_dm::networks::NetChangeNotif;
use rs_matter_dm::root_endpoint;
use rs_matter_dm_core::persist::KvBlobStoreAccess;
use rs_matter_dm_core::{DataModel, Endpoint, RunError};
use rs_matter_im::ReportDataHandler;
use rs_matter_transport::network::btp::Btp;
use rs_matter_transport::network::NoNetwork;
use rs_matter_utils::futures::{select, select3, select4, Coalesce};
use rs_matter_utils::sync::MaybeSend;

use crate::mdns::Mdns;
use crate::net::NetStack;
use crate::network::{Embedding, StackNetwork, WifiStackNetwork};
use crate::wireless::{
    GattPeripheral, MatterStackNoNetCommTask, MatterStackWirelessTask, UntilBleCommWindow,
    WirelessNetCtl,
};
use crate::{alloc_init, pin_alloc, weak_rand, MatterStack, RunOptions, StackCommPolicy, UserTask};

use super::{GattDriver, GattTask, PreexistingWireless};

impl<const B: usize, S, E> MatterStack<'_, B, S, E>
where
    S: WifiStackNetwork,
    E: Embedding,
{
    /// Run the Matter stack for a wireless network where the BLE and the Wifi stacks can co-exist.
    ///
    /// # Arguments
    /// - `wifi` - a user-provided `WifiCoex` implementation
    /// - `crypto` - a user-provided `Crypto` implementation
    /// - `handler` - a user-provided DM handler implementation
    /// - `kv` - a user-provided `KvBlobStoreAccess` implementation
    /// - `options` - the optional settings: `()` for the defaults, a `UserTask`, or an `Options`
    pub async fn run_wifi<W, C, H, K, O>(
        &self,
        mut wifi: W,
        crypto: C,
        handler: H,
        kv: K,
        options: O,
    ) -> Result<(), RunError>
    where
        W: WifiCoexDriver,
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        O: RunOptions,
    {
        let _lock = self.run_lock.lock().await;

        // Lent to the Network Commissioning handler of each phase
        let mut networks = self.networks.lock().await;

        info!("Matter Stack memory: {}b", core::mem::size_of_val(self));

        // Since this is the last code executed in the method, resetting the allocator should be safe
        // because all boxes returned by it should be dropped by then
        let _defer = scopeguard::guard((), |_| unsafe {
            self.bump.reset();
        });

        self.reset_transport()?;

        let (gen_diag, comm_policy, user, reports) = options.into_parts();

        let btp = alloc_init!(self.bump, Btp::init());

        let net_task = pin_alloc!(
            self.bump,
            self.wifi_coex_task(
                &mut networks,
                &btp,
                &mut wifi,
                crypto,
                handler,
                kv,
                &gen_diag,
                &comm_policy,
                user,
                reports
            )
        );

        net_task.await
    }

    /// Run the Matter stack for a wireless network where the BLE and the Wifi stacks cannot co-exist.
    ///
    /// # Arguments
    /// - `wifi` - a user-provided `Wifi` + `Gatt` implementation
    /// - `crypto` - a user-provided `Crypto` implementation
    /// - `handler` - a user-provided DM handler implementation
    /// - `kv` - a user-provided `KvBlobStoreAccess` implementation
    /// - `options` - the optional settings: `()` for the defaults, a `UserTask`, or an `Options`
    pub async fn run_wifi_no_coex<W, C, H, K, O>(
        &self,
        wifi: W,
        crypto: C,
        handler: H,
        kv: K,
        options: O,
    ) -> Result<(), RunError>
    where
        W: WifiDriver + GattDriver,
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        O: RunOptions,
    {
        let _lock = self.run_lock.lock().await;

        // Lent to the Network Commissioning handler of each phase
        let mut networks = self.networks.lock().await;

        info!("Matter Stack memory: {}b", core::mem::size_of_val(self));

        // Since this is the last code executed in the method, resetting the allocator should be safe
        // because all boxes returned by it should be dropped by then
        let _defer = scopeguard::guard((), |_| unsafe {
            self.bump.reset();
        });

        self.reset_transport()?;

        let (gen_diag, comm_policy, user, reports) = options.into_parts();

        let btp = alloc_init!(self.bump, Btp::init());

        let net_task = pin_alloc!(
            self.bump,
            self.wifi_no_coex_task(
                &mut networks,
                &btp,
                wifi,
                crypto,
                handler,
                kv,
                &gen_diag,
                &comm_policy,
                user,
                reports
            )
        );

        net_task.await
    }

    /// Run the Matter stack over the Wifi network only, without BLE.
    ///
    /// This is meant for a commissioned device whose driver does not support BLE.
    /// A commissioning window is advertised over the Wifi network only.
    ///
    /// An uncommissioned device can only be commissioned if its Wifi interface
    /// is connected by other means, as the stack has no network credentials yet.
    ///
    /// # Arguments
    /// - `wifi` - a user-provided `WifiDriver` implementation
    /// - `crypto` - a user-provided `Crypto` implementation
    /// - `handler` - a user-provided DM handler implementation
    /// - `kv` - a user-provided `KvBlobStoreAccess` implementation
    /// - `options` - the optional settings: `()` for the defaults, a `UserTask`, or an `Options`
    pub async fn run_wifi_oper<W, C, H, K, O>(
        &self,
        mut wifi: W,
        crypto: C,
        handler: H,
        kv: K,
        options: O,
    ) -> Result<(), RunError>
    where
        W: WifiDriver,
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        O: RunOptions,
    {
        let _lock = self.run_lock.lock().await;

        // Lent to the Network Commissioning handler
        let mut networks = self.networks.lock().await;

        info!("Matter Stack memory: {}b", core::mem::size_of_val(self));

        if !self.matter().has_fabrics() {
            warn!("Device is not commissioned; without BLE it is reachable only if Wifi is connected by other means");
        }

        // Since this is the last code executed in the method, resetting the allocator should be safe
        // because all boxes returned by it should be dropped by then
        let _defer = scopeguard::guard((), |_| unsafe {
            self.bump.reset();
        });

        self.reset_transport()?;

        let (gen_diag, comm_policy, user, reports) = options.into_parts();

        let net_task = pin_alloc!(
            self.bump,
            self.wifi_oper_task(
                &mut networks,
                &mut wifi,
                crypto,
                handler,
                kv,
                &gen_diag,
                &comm_policy,
                user,
                reports
            )
        );

        net_task.await
    }

    #[allow(clippy::too_many_arguments)]
    fn wifi_oper_task<'t, W, C, H, K, U, R>(
        &'t self,
        networks: &'t mut S::Store,
        wifi: &'t mut W,
        crypto: C,
        handler: H,
        kv: K,
        gen_diag: &'t dyn GenDiag,
        comm_policy: &'t dyn CommPolicy,
        mut user: U,
        reports: R,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend + 't
    where
        W: WifiDriver,
        C: Crypto + 't,
        H: DataModel + 't,
        K: KvBlobStoreAccess + 't,
        U: UserTask + 't,
        R: ReportDataHandler + 't,
    {
        // This builds the task of the operational phase of `wifi_no_coex_task`, with the same
        // types, so that a firmware that runs both, commissioned and not, compiles the
        // operational stack once. It is not wrapped in `UntilBleCommWindow`, so it never hands
        // the radio over.
        async move {
            WifiDriver::run(
                wifi,
                MatterStackWirelessTask::<
                    '_,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    <W as WifiDriver>::NetCtl<'_>,
                > {
                    stack: self,
                    gen_diag,
                    comm_policy,
                    networks,
                    crypto: &crypto,
                    handler: &handler,
                    kv: &kv,
                    user_task: &mut user,
                    reports: &reports,
                    net_type: NetworkType::Wifi,
                    btp: None,
                    _network: PhantomData::<fn() -> wireless::Wifi>,
                    _net_ctl: PhantomData,
                },
            )
            .await
        }
    }

    /// Run the Matter stack over a Wifi network that is configured by other means than
    /// Matter, without BLE.
    ///
    /// The node has no Network Commissioning cluster, so the stack never scans, connects or
    /// disconnects the Wifi interface: the driver, or the user, has to bring it up and keep it
    /// connected. A commissioning window is advertised over the Wifi network only.
    ///
    /// The root endpoint metadata has to leave out Network Commissioning too: use
    /// `wifi_no_net_comm_root_endpoint()` or `root_endpoint!(wifi_no_net_comm)`.
    ///
    /// The networks store of the stack is not used, so `WifiNetworks<0>` is enough.
    ///
    /// # Arguments
    /// - `wifi` - a user-provided `WifiNoNetCommDriver` implementation
    /// - `crypto` - a user-provided `Crypto` implementation
    /// - `handler` - a user-provided DM handler implementation
    /// - `kv` - a user-provided `KvBlobStoreAccess` implementation
    /// - `options` - the optional settings: `()` for the defaults, a `UserTask`, or an `Options`
    pub async fn run_wifi_no_net_comm<W, C, H, K, O>(
        &self,
        mut wifi: W,
        crypto: C,
        handler: H,
        kv: K,
        options: O,
    ) -> Result<(), RunError>
    where
        W: WifiNoNetCommDriver,
        C: Crypto,
        H: DataModel,
        K: KvBlobStoreAccess,
        O: RunOptions,
    {
        let _lock = self.run_lock.lock().await;

        info!("Matter Stack memory: {}b", core::mem::size_of_val(self));

        // Since this is the last code executed in the method, resetting the allocator should be safe
        // because all boxes returned by it should be dropped by then
        let _defer = scopeguard::guard((), |_| unsafe {
            self.bump.reset();
        });

        self.reset_transport()?;

        let (gen_diag, comm_policy, user, reports) = options.into_parts();

        let net_task = pin_alloc!(
            self.bump,
            self.wifi_no_net_comm_task(
                &mut wifi,
                crypto,
                handler,
                kv,
                &gen_diag,
                &comm_policy,
                user,
                reports
            )
        );

        net_task.await
    }

    #[allow(clippy::too_many_arguments)]
    fn wifi_no_net_comm_task<'t, W, C, H, K, U, R>(
        &'t self,
        wifi: &'t mut W,
        crypto: C,
        handler: H,
        kv: K,
        gen_diag: &'t dyn GenDiag,
        comm_policy: &'t dyn CommPolicy,
        user: U,
        reports: R,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend + 't
    where
        W: WifiNoNetCommDriver + 't,
        C: Crypto + 't,
        H: DataModel + 't,
        K: KvBlobStoreAccess + 't,
        U: UserTask + 't,
        R: ReportDataHandler + 't,
    {
        WifiNoNetCommDriver::run(
            wifi,
            MatterStackNoNetCommTask {
                stack: self,
                gen_diag,
                comm_policy,
                crypto,
                handler,
                kv,
                user_task: user,
                reports,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn wifi_coex_task<'t, W, C, H, K, U, R>(
        &'t self,
        networks: &'t mut S::Store,
        btp: &'t Btp,
        wifi: &'t mut W,
        crypto: C,
        handler: H,
        kv: K,
        gen_diag: &'t dyn GenDiag,
        comm_policy: &'t dyn CommPolicy,
        mut user: U,
        reports: R,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend + 't
    where
        W: WifiCoexDriver,
        C: Crypto + 't,
        H: DataModel + 't,
        K: KvBlobStoreAccess + 't,
        U: UserTask + 't,
        R: ReportDataHandler + 't,
    {
        // The coex task never builds a `WirelessNetCtl` chain via `Q`, so its
        // phantom net-ctl type is an irrelevant placeholder.
        // `&kv` is also lent to the driver so it can persist its own state.
        // Borrows `crypto`, `handler`, `kv`, `user` and `reports` like `wifi_oper_task`, so that a
        // firmware that runs both, commissioned and not, compiles the operational stack once.
        async move {
            wifi.run(
                MatterStackWirelessTask::<'_, _, _, _, _, _, _, _, _, _, NoopWirelessNetCtl> {
                    stack: self,
                    gen_diag,
                    comm_policy,
                    networks,
                    crypto: &crypto,
                    handler: &handler,
                    kv: &kv,
                    user_task: &mut user,
                    reports: &reports,
                    net_type: NetworkType::Wifi,
                    btp: Some(btp),
                    _network: PhantomData::<fn() -> wireless::Wifi>,
                    _net_ctl: PhantomData,
                },
            )
            .await
        }
    }

    #[allow(clippy::manual_async_fn, clippy::too_many_arguments)]
    fn wifi_no_coex_task<'t, W, C, H, K, U, R>(
        &'t self,
        networks: &'t mut S::Store,
        btp: &'t Btp,
        mut wifi: W,
        crypto: C,
        handler: H,
        kv: K,
        gen_diag: &'t dyn GenDiag,
        comm_policy: &'t dyn CommPolicy,
        mut user: U,
        reports: R,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend + 't
    where
        W: WifiDriver + GattDriver + 't,
        C: Crypto + 't,
        H: DataModel + 't,
        K: KvBlobStoreAccess + 't,
        U: UserTask + 't,
        R: ReportDataHandler + 't,
    {
        async move {
            loop {
                // BLE carries a commissioning window that the device opened for itself; one that an
                // administrator re-opened over CASE is advertised over the operational IP network
                // alone. Deliberately not `has_fabrics`: a commissioned device that re-opens a basic
                // window has to become reachable over BLE again, and an uncommissioned one whose
                // window has expired has nothing left to advertise.
                if self
                    .matter()
                    .comm_window_state()
                    .is_open_on_all_transports()
                {
                    self.reset_net_ctl_state();

                    GattDriver::run(
                        &mut wifi,
                        MatterStackWirelessTask::<
                            '_,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            <W as WifiDriver>::NetCtl<'_>,
                        > {
                            stack: self,
                            gen_diag,
                            comm_policy,
                            networks: &mut *networks,
                            crypto: &crypto,
                            handler: &handler,
                            kv: &kv,
                            user_task: &mut user,
                            reports: &reports,
                            net_type: NetworkType::Wifi,
                            btp: Some(btp),
                            _network: PhantomData::<fn() -> wireless::Wifi>,
                            _net_ctl: PhantomData,
                        },
                    )
                    .await?;
                }

                WifiDriver::run(
                    &mut wifi,
                    UntilBleCommWindow {
                        stack: self,
                        task: MatterStackWirelessTask::<
                            '_,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            _,
                            <W as WifiDriver>::NetCtl<'_>,
                        > {
                            stack: self,
                            gen_diag,
                            comm_policy,
                            networks: &mut *networks,
                            crypto: &crypto,
                            handler: &handler,
                            kv: &kv,
                            user_task: &mut user,
                            reports: &reports,
                            net_type: NetworkType::Wifi,
                            btp: Some(btp),
                            _network: PhantomData::<fn() -> wireless::Wifi>,
                            _net_ctl: PhantomData,
                        },
                    },
                )
                .await?;
            }
        }
    }

    /// Return a metadata for the root (Endpoint 0) of the Matter Node
    /// configured for BLE+Wifi network.
    pub const fn wifi_root_endpoint() -> Endpoint<'static> {
        const ENDPOINT: Endpoint<'static> = root_endpoint!(wifi);

        ENDPOINT
    }

    /// Return a metadata for the root (Endpoint 0) of the Matter Node
    /// configured for a Wifi network without Network Commissioning, as
    /// `run_wifi_no_net_comm` runs it.
    pub const fn wifi_no_net_comm_root_endpoint() -> Endpoint<'static> {
        const ENDPOINT: Endpoint<'static> = root_endpoint!(wifi_no_net_comm);

        ENDPOINT
    }
}

/// A trait representing a task that needs access to the operational wireless interface (Wifi or Thread)
/// (Netif, UDP stack and Wireless controller) to perform its work.
pub trait WifiTask: MaybeSend {
    /// Run the task with the given network stack, network interface, wireless controller and mDNS
    fn run<S, N, C, M>(
        &mut self,
        net_stack: S,
        netif: N,
        net_ctl: C,
        mdns: M,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
        C: NetCtl + WifiDiag + NetChangeNotif,
        M: Mdns;
}

impl<T> WifiTask for &mut T
where
    T: WifiTask,
{
    fn run<S, N, C, M>(
        &mut self,
        net_stack: S,
        netif: N,
        net_ctl: C,
        mdns: M,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
        C: NetCtl + WifiDiag + NetChangeNotif,
        M: Mdns,
    {
        T::run(*self, net_stack, netif, net_ctl, mdns)
    }
}

/// A trait for running a task within a context where the wireless interface is initialized and operable
pub trait WifiDriver: MaybeSend {
    /// The Wifi network controller type this driver produces in its operational
    /// phase. Naming it here lets the commissioning and operational handler chains
    /// be built with the SAME `WirelessNetCtl<Self::NetCtl<'_>>` net-ctl type,
    /// yielding a single handler-chain monomorphization. The bound is Wifi's own
    /// (`WifiDiag`) — a Wifi controller is never asked to be a Thread one.
    type NetCtl<'a>: NetCtl + WifiDiag + NetChangeNotif
    where
        Self: 'a;

    /// Setup the radio to operate in wireless (Wifi or Thread) mode
    /// and run the given task.
    ///
    /// Log why the driver fails before returning the error, as a [`RunError`] does not
    /// hold it. An error of the task is logged already.
    fn run<T>(&mut self, task: T) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        T: WifiTask;
}

impl<T> WifiDriver for &mut T
where
    T: WifiDriver,
{
    type NetCtl<'a>
        = T::NetCtl<'a>
    where
        Self: 'a;

    fn run<A>(&mut self, task: A) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        A: WifiTask,
    {
        T::run(self, task)
    }
}

/// A trait representing a task that needs access to the operational wireless interface (Wifi or Thread)
/// as well as to the commissioning BTP GATT peripheral.
///
/// Typically, tasks performing the Matter concurrent commissioning workflow will implement this trait.
pub trait WifiCoexTask: MaybeSend {
    /// Run the task with the given network stack, network interface, wireless controller and mDNS
    fn run<S, N, C, M, G>(
        &mut self,
        net_stack: S,
        netif: N,
        net_ctl: C,
        mdns: M,
        gatt: G,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
        C: NetCtl + WifiDiag + NetChangeNotif,
        M: Mdns,
        G: GattPeripheral;
}

impl<T> WifiCoexTask for &mut T
where
    T: WifiCoexTask,
{
    fn run<S, N, C, M, G>(
        &mut self,
        net_stack: S,
        netif: N,
        net_ctl: C,
        mdns: M,
        gatt: G,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
        C: NetCtl + WifiDiag + NetChangeNotif,
        M: Mdns,
        G: GattPeripheral,
    {
        T::run(*self, net_stack, netif, net_ctl, mdns, gatt)
    }
}

/// A trait for running a task within a context where both the wireless interface (Thread or Wifi)
/// is initialized and operable, as well as the BLE GATT peripheral is also operable.
///
/// Typically, tasks performing the Matter concurrent commissioning workflow will be run by
/// implementations of this trait.
pub trait WifiCoexDriver: MaybeSend {
    /// Setup the radio to operate in wireless coexist mode (Wifi or Thread + BLE)
    /// and run the given task.
    ///
    /// Log why the driver fails before returning the error, as a [`RunError`] does not
    /// hold it. An error of the task is logged already.
    fn run<T>(&mut self, task: T) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        T: WifiCoexTask;
}

impl<T> WifiCoexDriver for &mut T
where
    T: WifiCoexDriver,
{
    fn run<A>(&mut self, task: A) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        A: WifiCoexTask,
    {
        T::run(self, task)
    }
}

/// A trait representing a task that needs access to the operational Wifi interface (network
/// stack, Netif and Wi-Fi diagnostics) of a node whose Wifi network is configured by other
/// means than Matter.
pub trait WifiNoNetCommTask: MaybeSend {
    /// Run the task with the given network stack, network interface, Wi-Fi diagnostics and mDNS
    fn run<S, N, D, M>(
        &mut self,
        net_stack: S,
        netif: N,
        wifi_diag: D,
        mdns: M,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
        D: WifiDiag,
        M: Mdns;
}

impl<T> WifiNoNetCommTask for &mut T
where
    T: WifiNoNetCommTask,
{
    fn run<S, N, D, M>(
        &mut self,
        net_stack: S,
        netif: N,
        wifi_diag: D,
        mdns: M,
    ) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        S: NetStack,
        N: NetifDiag + NetChangeNotif,
        D: WifiDiag,
        M: Mdns,
    {
        T::run(*self, net_stack, netif, wifi_diag, mdns)
    }
}

/// A trait for running a task within a context where the Wifi interface is initialized, on a
/// node whose Wifi network is configured by other means than Matter.
///
/// Unlike a `WifiDriver`, it has no network controller to give to the task: the driver, or the
/// user, connects the Wifi interface and keeps it connected.
pub trait WifiNoNetCommDriver: MaybeSend {
    /// Setup the Wifi interface and run the given task.
    ///
    /// Log why the driver fails before returning the error, as a [`RunError`] does not
    /// hold it. An error of the task is logged already.
    fn run<T>(&mut self, task: T) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        T: WifiNoNetCommTask;
}

impl<T> WifiNoNetCommDriver for &mut T
where
    T: WifiNoNetCommDriver,
{
    fn run<A>(&mut self, task: A) -> impl Future<Output = Result<(), RunError>> + MaybeSend
    where
        A: WifiNoNetCommTask,
    {
        T::run(self, task)
    }
}

impl<S, N, C, M, P> WifiDriver for PreexistingWireless<S, N, C, M, P>
where
    P: MaybeSend,
    S: NetStack,
    N: NetifDiag + NetChangeNotif,
    C: NetCtl + WifiDiag + NetChangeNotif,
    M: Mdns,
{
    // The task receives `&self.net_ctl` (a `&C`), so the chain net-ctl type is
    // `&'a C` (which satisfies the bounds via the blanket `impl Trait for &T`).
    type NetCtl<'a>
        = &'a C
    where
        Self: 'a;

    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: WifiTask,
    {
        task.run(&self.net_stack, &self.netif, &self.net_ctl, &mut self.mdns)
            .await
    }
}

impl<S, N, C, M, P> WifiNoNetCommDriver for PreexistingWireless<S, N, C, M, P>
where
    P: MaybeSend,
    S: NetStack,
    N: NetifDiag + NetChangeNotif,
    C: WifiDiag,
    M: Mdns,
{
    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: WifiNoNetCommTask,
    {
        task.run(&self.net_stack, &self.netif, &self.net_ctl, &mut self.mdns)
            .await
    }
}

impl<S, N, C, M, P> WifiCoexDriver for PreexistingWireless<S, N, C, M, P>
where
    S: NetStack,
    N: NetifDiag + NetChangeNotif,
    C: NetCtl + WifiDiag + NetChangeNotif,
    M: Mdns,
    P: GattPeripheral,
{
    async fn run<T>(&mut self, mut task: T) -> Result<(), RunError>
    where
        T: WifiCoexTask,
    {
        task.run(
            &self.net_stack,
            &self.netif,
            &self.net_ctl,
            &mut self.mdns,
            &mut self.gatt,
        )
        .await
    }
}

impl<'a, const B: usize, S, E, C, H, K, U, R, Q> GattTask
    for MatterStackWirelessTask<'a, B, wireless::Wifi, S, E, C, H, K, U, R, Q>
where
    S: StackNetwork,
    E: Embedding,
    C: Crypto,
    H: DataModel,
    K: KvBlobStoreAccess,
    U: MaybeSend,
    R: ReportDataHandler,
    Q: NetCtl + WifiDiag + NetChangeNotif,
{
    async fn run<P>(&mut self, peripheral: P) -> Result<(), RunError>
    where
        P: GattPeripheral,
    {
        let net_ctl = NetCtlWithStatusImpl::new(
            &self.stack.net_state,
            WirelessNetCtl::<Q>::Commissioning(NetworkType::Wifi),
        );

        let comm_policy = StackCommPolicy::new(self.comm_policy, false);

        // No netif during the BLE phase; the operational network clusters
        // are chained on top of the user's handler with the commissioning
        // net-ctl, and re-chained with the operational one once Wifi/Thread
        // is up (`WifiTask::run`).
        let combined = wifi_net_handler(
            &self.stack.matter,
            &comm_policy,
            self.gen_diag,
            &(),
            &net_ctl,
            &mut *self.networks,
            &net_ctl,
            &self.handler,
            weak_rand(&self.crypto)?,
        );
        let im = self.stack.im(
            &self.crypto,
            (&self.handler, combined),
            &self.kv,
            &self.reports,
        );

        let mut btp_task = pin!(self
            .stack
            .run_btp(unwrap!(self.btp), &self.crypto, peripheral));

        let mut im_task = pin!(self.stack.run_im(&im));

        select(&mut btp_task, &mut im_task).coalesce().await
    }
}

impl<'a, const B: usize, S, E, C, H, K, X, R, Z> WifiTask
    for MatterStackWirelessTask<'a, B, wireless::Wifi, S, E, C, H, K, X, R, Z>
where
    S: StackNetwork,
    E: Embedding,
    C: Crypto,
    H: DataModel,
    K: KvBlobStoreAccess,
    X: UserTask,
    R: ReportDataHandler,
    Z: NetCtl + WifiDiag + NetChangeNotif,
{
    async fn run<T, N, Q, D>(
        &mut self,
        net_stack: T,
        netif: N,
        net_ctl: Q,
        mut mdns: D,
    ) -> Result<(), RunError>
    where
        T: NetStack,
        N: NetifDiag + NetChangeNotif,
        Q: NetCtl + WifiDiag + NetChangeNotif,
        D: Mdns,
    {
        info!("Wifi driver started");

        let net_ctl_s =
            NetCtlWithStatusImpl::new(&self.stack.net_state, WirelessNetCtl::Operational(&net_ctl));

        // Non-concurrent commissioning deferred connect. In BLE-only commissioning
        // the commissioner's `ConnectNetwork` is deferred (Wifi can't run during
        // BLE) and must be replayed once the operational network is up but *before*
        // `CommissioningComplete`. The handler's connection manager only connects
        // *after* the device is commissioned, so this one-shot connect is
        // performed here - before the handler borrows the networks store. The
        // target network ID is the one the commissioner selected, remembered in
        // `NetCtlState`.
        let deferred_connect_id = self
            .stack
            .net_state
            .lock(|state| state.is_prov_ready().then(|| state.network_id.clone()));

        if let Some(network_id) = deferred_connect_id {
            info!("Non-concurrent commissioning: performing the deferred connect");

            let mut buf = [0u8; MAX_CREDS_SIZE];

            // Then the commissioning cannot complete: the fail-safe expires, and the radio
            // goes back to BLE
            if let Err(e) =
                connect_once(&mut *self.networks, &net_ctl_s, &network_id, &mut buf).await
            {
                warn!("Deferred connect failed: {:?}", e);
            }
        }

        let comm_policy = StackCommPolicy::new(self.comm_policy, false);

        // The Network Commissioning handler drives the maintenance `WirelessMgr`
        // with the operational `net_ctl`.
        let combined = wifi_net_handler(
            &self.stack.matter,
            &comm_policy,
            self.gen_diag,
            &netif,
            &net_ctl_s,
            &mut *self.networks,
            &net_ctl_s,
            &self.handler,
            weak_rand(&self.crypto)?,
        );
        let im = self.stack.im(
            &self.crypto,
            (&self.handler, combined),
            &self.kv,
            &self.reports,
        );

        let stack = &self.stack;

        let mut net_task = pin!(stack.run_oper_net(
            &self.crypto,
            &net_stack,
            0, // TODO
            core::future::pending(),
            Option::<(NoNetwork, NoNetwork)>::None
        ));

        let mut mdns_task =
            pin!(stack.run_oper_netif_mdns(&self.crypto, &net_stack, &netif, &mut mdns));

        let mut im_task = pin!(self.stack.run_im(&im));

        let mut user_task = pin!(self.user_task.run(&net_stack, &netif));

        select4(&mut net_task, &mut mdns_task, &mut im_task, &mut user_task)
            .coalesce()
            .await
    }
}

impl<const B: usize, S, E, C, H, K, X, R> WifiNoNetCommTask
    for MatterStackNoNetCommTask<'_, B, S, E, C, H, K, X, R>
where
    S: StackNetwork,
    E: Embedding,
    C: Crypto,
    H: DataModel,
    K: KvBlobStoreAccess,
    X: UserTask,
    R: ReportDataHandler,
{
    async fn run<T, N, D, M>(
        &mut self,
        net_stack: T,
        netif: N,
        wifi_diag: D,
        mut mdns: M,
    ) -> Result<(), RunError>
    where
        T: NetStack,
        N: NetifDiag + NetChangeNotif,
        D: WifiDiag,
        M: Mdns,
    {
        info!("Wifi driver started");

        let comm_policy = StackCommPolicy::new(self.comm_policy, false);

        let combined = wifi_no_net_comm_handler(
            &self.stack.matter,
            &comm_policy,
            self.gen_diag,
            &netif,
            &wifi_diag,
            &self.handler,
            weak_rand(&self.crypto)?,
        );
        let im = self.stack.im(
            &self.crypto,
            (&self.handler, combined),
            &self.kv,
            &self.reports,
        );

        let stack = &self.stack;

        let mut net_task = pin!(stack.run_oper_net(
            &self.crypto,
            &net_stack,
            0, // TODO
            core::future::pending(),
            Option::<(NoNetwork, NoNetwork)>::None
        ));

        let mut mdns_task =
            pin!(stack.run_oper_netif_mdns(&self.crypto, &net_stack, &netif, &mut mdns));

        let mut im_task = pin!(self.stack.run_im(&im));

        let mut user_task = pin!(self.user_task.run(&net_stack, &netif));

        select4(&mut net_task, &mut mdns_task, &mut im_task, &mut user_task)
            .coalesce()
            .await
    }
}

impl<const B: usize, S, E, X> WifiTask for UntilBleCommWindow<'_, B, S, E, X>
where
    S: StackNetwork,
    E: Embedding,
    X: WifiTask,
{
    async fn run<T, N, Q, D>(
        &mut self,
        net_stack: T,
        netif: N,
        net_ctl: Q,
        mdns: D,
    ) -> Result<(), RunError>
    where
        T: NetStack,
        N: NetifDiag + NetChangeNotif,
        Q: NetCtl + WifiDiag + NetChangeNotif,
        D: Mdns,
    {
        let stack = self.stack;

        let mut task = pin!(self.task.run(net_stack, netif, net_ctl, mdns));

        // Hand the radio back to BLE once a commissioning window has to be advertised there:
        // a new one opens, or the commissioning this phase is finishing fails.
        let mut comm_window_task = pin!(async {
            stack.wait_ble_comm_window().await;

            info!("Commissioning window open; handing the radio back to BLE");

            Ok(())
        });

        select(&mut task, &mut comm_window_task).coalesce().await
    }
}

impl<'a, const B: usize, S, E, C, H, K, X, R, Z> WifiCoexTask
    for MatterStackWirelessTask<'a, B, wireless::Wifi, S, E, C, H, K, X, R, Z>
where
    S: StackNetwork,
    E: Embedding,
    C: Crypto,
    H: DataModel,
    K: KvBlobStoreAccess,
    X: UserTask,
    R: ReportDataHandler,
    Z: NetCtl + WifiDiag + NetChangeNotif,
{
    async fn run<T, N, Q, D, G>(
        &mut self,
        net_stack: T,
        netif: N,
        net_ctl: Q,
        mut mdns: D,
        mut gatt: G,
    ) -> Result<(), RunError>
    where
        T: NetStack,
        N: NetifDiag + NetChangeNotif,
        Q: NetCtl + WifiDiag + NetChangeNotif,
        D: Mdns,
        G: GattPeripheral,
    {
        info!("Wifi and BLE drivers started");

        let net_ctl_s =
            NetCtlWithStatusImpl::new(&self.stack.net_state, WirelessNetCtl::Operational(&net_ctl));

        let comm_policy = StackCommPolicy::new(self.comm_policy, true);

        // The Network Commissioning handler drives the maintenance `WirelessMgr`
        // with the operational `net_ctl`; `run_net_coex` only runs the BTP coex
        // transport.
        let combined = wifi_net_handler(
            &self.stack.matter,
            &comm_policy,
            self.gen_diag,
            &netif,
            &net_ctl_s,
            &mut *self.networks,
            &net_ctl_s,
            &self.handler,
            weak_rand(&self.crypto)?,
        );
        let im = self.stack.im(
            &self.crypto,
            (&self.handler, combined),
            &self.kv,
            &self.reports,
        );

        let stack = &self.stack;
        let bump = &stack.bump;

        let mut net_task = pin_alloc!(
            bump,
            stack.run_net_coex(
                unwrap!(self.btp),
                &self.crypto,
                &net_stack,
                &netif,
                &mut mdns,
                &mut gatt
            )
        );

        let mut im_task = pin_alloc!(bump, self.stack.run_im_with_bump(&im));

        let mut user_task = pin_alloc!(bump, self.user_task.run(&net_stack, &netif));

        select3(&mut net_task, &mut im_task, &mut user_task)
            .coalesce()
            .await
    }
}
