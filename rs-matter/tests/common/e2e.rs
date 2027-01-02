/*
 *
 *    Copyright (c) 2024-2027 Project CHIP Authors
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

use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use core::num::NonZeroU8;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use embassy_sync::zerocopy_channel::{Channel, Receiver, Sender};

use rs_matter::acl::{AclEntry, AuthMode};
use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::clusters::basic_info::BasicInfoConfig;
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::{DataModel, Privilege};
use rs_matter::error::Error;
use rs_matter::im::{InteractionModel, InteractionModelState};
use rs_matter::persist::{DummyKvBlobStore, KvBlobStore};
use rs_matter::respond::{ExchangeHandler, Responder};
use rs_matter::sc::ExchangeInitiator as _;
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{
    Address, NetworkError, NetworkReceive, NetworkSend, NoNetwork, MAX_RX_PACKET_SIZE,
    MAX_TX_PACKET_SIZE,
};
use rs_matter::transport::session::{NocCatIds, ReservedSession, SessionMode};
use rs_matter::transport::MatterBuffers;
use rs_matter::utils::futures::{select3, select4, Coalesce};
use rs_matter::utils::storage::Vec;
use rs_matter::utils::sync::blocking::raw::MatterRawMutex;
use rs_matter::{Matter, MATTER_PORT};

pub mod im;
pub mod test;
pub mod tlv;

pub const TEST_PEER_ID: u64 = 445566;

const TEST_PEER_ADDR: Address =
    Address::Udp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));

const TEST_PEER_TCP_ADDR: Address =
    Address::Tcp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));

/// Create a new runner with default category IDs.
pub fn new_default_runner() -> E2eRunner<impl Crypto> {
    new_runner(NocCatIds::default())
}

/// Create a new runner with default category IDs, whose session runs over TCP
/// and so carries large messages.
// The `common` module is shared by several test binaries; this helper is
// used only by `data_model_tests`.
#[allow(unused)]
pub fn new_default_tcp_runner() -> E2eRunner<impl Crypto> {
    let mut runner = new_default_runner();
    runner.peer_addr = TEST_PEER_TCP_ADDR;
    runner
}

/// Create a new runner with the given category IDs.
pub fn new_runner(cat_ids: NocCatIds) -> E2eRunner<impl Crypto> {
    E2eRunner::new(test_only_crypto(), cat_ids)
}

/// Create a new runner with default category IDs whose device-under-test
/// serves the given `BasicInfoConfig` instead of `E2E_DEV_DET`.
///
/// For tests exercising configuration-derived behavior (e.g. the
/// `BasicInfoConfig` factory defaults for `Location` / `DeviceLocation`).
// The `common` module is shared by several test binaries; this helper is
// used only by `data_model_tests`.
#[allow(unused)]
pub fn new_default_runner_with_dev_det(
    dev_det: &'static BasicInfoConfig<'static>,
) -> E2eRunner<impl Crypto> {
    E2eRunner::new_with_dev_det(test_only_crypto(), NocCatIds::default(), dev_det)
}

// Set large enough that we can store more events than fit in an ethernet frame, so we can test "long reads"
pub const E2E_EVENTS_BUF_SIZE: usize = 1024 * 4;

/// `TEST_DEV_DET`, taking batched invokes, which the tests exercise.
const E2E_DEV_DET: BasicInfoConfig<'static> = BasicInfoConfig {
    max_paths_per_invoke: 5,
    ..TEST_DEV_DET
};

/// A test runner for end-to-end tests.
///
/// The runner works by instantiating two `Matter` instances, one for the local node and one for the
/// remote node which is being tested. The instances are connected over a fake UDP network.
///
/// The runner then pre-set a single session between the two nodes and runs all tests in the context
/// of a single exchange per test run.
///
/// All transport-related state is reset between test runs.
pub struct E2eRunner<C> {
    pub matter: Matter<'static>,
    matter_client: Matter<'static>,
    crypto: C,
    buffers: MatterBuffers,
    pub state: InteractionModelState<3, E2E_EVENTS_BUF_SIZE>,
    cat_ids: NocCatIds,
    /// The address of the session between the two instances.
    peer_addr: Address,
    /// While set, every packet the remote (tested) instance sends is lost.
    lose_remote_tx: AtomicBool,
    /// How many packets of the remote (tested) instance were lost that way.
    lost_remote_tx: AtomicUsize,
}

impl<C: Crypto> E2eRunner<C> {
    /// The ID of the local Matter instance
    pub const PEER_ID: u64 = TEST_PEER_ID;

    /// The ID of the remote (tested) Matter instance
    pub const REMOTE_PEER_ID: u64 = 123456;

    /// Create a new runner with the given category IDs.
    pub fn new(crypto: C, cat_ids: NocCatIds) -> E2eRunner<C> {
        Self::new_with_dev_det(crypto, cat_ids, &E2E_DEV_DET)
    }

    /// Like [`Self::new`], but the device-under-test `Matter` instance
    /// serves the given `BasicInfoConfig` instead of `E2E_DEV_DET`.
    pub fn new_with_dev_det(
        crypto: C,
        cat_ids: NocCatIds,
        dev_det: &'static BasicInfoConfig<'static>,
    ) -> E2eRunner<C> {
        E2eRunner {
            matter: Self::new_matter(dev_det),
            matter_client: Self::new_matter(&TEST_DEV_DET),
            crypto,
            buffers: MatterBuffers::new(),
            state: InteractionModelState::new(),
            cat_ids,
            peer_addr: TEST_PEER_ADDR,
            lose_remote_tx: AtomicBool::new(false),
            lost_remote_tx: AtomicUsize::new(0),
        }
    }

    /// Initialize the local and remote (tested) Matter instances
    /// that the runner owns
    pub fn init(&self) -> Result<(), Error> {
        self.lose_remote_tx.store(false, Ordering::Relaxed);
        self.lost_remote_tx.store(0, Ordering::Relaxed);

        Self::init_matter(
            &self.matter,
            &self.crypto,
            Self::REMOTE_PEER_ID,
            Self::PEER_ID,
            &self.cat_ids,
            self.peer_addr,
        )?;

        Self::init_matter(
            &self.matter_client,
            &self.crypto,
            Self::PEER_ID,
            Self::REMOTE_PEER_ID,
            &self.cat_ids,
            self.peer_addr,
        )
    }

    /// Replace all sessions of the local and the remote (tested) Matter instances
    /// with a new one between the two, as if the local node had connected again.
    ///
    /// Unlike [`init`](Self::init), this can be called while the runner runs.
    #[allow(unused)]
    pub fn reconnect(&self) -> Result<(), Error> {
        for (matter, local_nodeid, remote_nodeid) in [
            (&self.matter, Self::REMOTE_PEER_ID, Self::PEER_ID),
            (&self.matter_client, Self::PEER_ID, Self::REMOTE_PEER_ID),
        ] {
            matter.with_state(|state| state.sessions.remove_where(|_| true));

            Self::add_session(
                matter,
                &self.crypto,
                local_nodeid,
                remote_nodeid,
                &self.cat_ids,
                self.peer_addr,
            )?;
        }

        Ok(())
    }

    /// Get the Matter instance for the local node (the test driver).
    pub fn matter_client(&self) -> &Matter<'static> {
        &self.matter_client
    }

    /// Lose (or stop losing) every packet the remote (tested) instance sends,
    /// as if the local node had become unreachable.
    ///
    /// Not honored by [`run_responder`](Self::run_responder); reset by
    /// [`init`](Self::init).
    // The `common` module is shared by several test binaries; this helper is
    // used only by `im_tests`.
    #[allow(unused)]
    pub fn lose_remote_tx(&self, lose: bool) {
        self.lose_remote_tx.store(lose, Ordering::Relaxed);
    }

    /// How many packets of the remote (tested) instance were lost so far.
    #[allow(unused)]
    pub fn lost_remote_tx(&self) -> usize {
        self.lost_remote_tx.load(Ordering::Relaxed)
    }

    /// Add a default ACL entry to the remote (tested) Matter instance.
    pub fn add_default_acl(&self) {
        // Only allow the standard peer node id of the IM Engine
        let mut default_acl = AclEntry::new(None, Privilege::ADMIN, AuthMode::Case);
        default_acl.add_subject(Self::PEER_ID).unwrap();
        self.matter.with_state(|state| {
            state
                .fabrics
                .fabric_mut(NonZeroU8::new(1).unwrap())
                .unwrap()
                .acl_add(default_acl)
                .unwrap();
        });
    }

    /// Initiates a new exchange on the local Matter instance
    pub async fn initiate_exchange(&self) -> Result<Exchange<'_>, Error> {
        Ok(Exchange::initiate(
            self.matter_client(),
            rs_matter::crypto::test_only_crypto(),
            NonZeroU8::new(1).unwrap(), /*just one fabric in tests*/
            Self::REMOTE_PEER_ID,
        )
        .await?)
    }

    /// Runs both the local and the remote (tested) Matter instances,
    /// by connecting them with a fake UDP network.
    ///
    /// The remote (tested) Matter instance will run with the provided DM handler.
    ///
    /// The local Matter instance does not have a DM handler as it is only used to
    /// drive the tests (i.e. it does not have any server clusters and such).
    pub async fn run<H>(&self, handler: H) -> Result<(), Error>
    where
        H: DataModel,
    {
        self.run_with(handler, &self.state, DummyKvBlobStore, false)
            .await
    }

    /// Like [`run`](Self::run), but drives the remote (tested) data model over
    /// an explicit [`InteractionModelState`] and key-value store, and optionally
    /// resumes persisted subscriptions before serving traffic.
    ///
    /// This is what makes a reboot testable: run once to establish + persist a
    /// subscription (into a retained `kv`), then run again with a *fresh* state
    /// and `resume = true` over the *same* `kv` to re-hydrate it — the moral
    /// equivalent of the device restarting with its storage intact.
    pub async fn run_with<H, K, const NS: usize, const NE: usize>(
        &self,
        handler: H,
        state: &InteractionModelState<NS, NE>,
        kv_store: K,
        resume: bool,
    ) -> Result<(), Error>
    where
        H: DataModel,
        K: KvBlobStore,
    {
        self.run_with_setup(handler, state, kv_store, resume, || Ok(()))
            .await
    }

    /// Like [`run_with`](Self::run_with), with a setup hook after the default
    /// sessions are initialized and before the transports and data model run.
    /// This lets recovery tests start without an established peer session.
    pub async fn run_with_setup<H, K, F, const NS: usize, const NE: usize>(
        &self,
        handler: H,
        state: &InteractionModelState<NS, NE>,
        kv_store: K,
        resume: bool,
        setup: F,
    ) -> Result<(), Error>
    where
        H: DataModel,
        K: KvBlobStore,
        F: FnOnce() -> Result<(), Error>,
    {
        self.init()?;
        setup()?;

        // The e2e fixtures assert exact event queues; the boot-time
        // `BasicInformation::StartUp` emission is covered end-to-end by the
        // chip-tool integration tests (`TC_BINFO_2_2`), so keep it out of the
        // deterministic unit expectations here.
        state.suppress_start_up_event();

        let mut buf1 = [Vec::new(); 1];
        let mut buf2 = [Vec::new(); 1];

        let mut pipe1 = NetworkPipe::<MAX_RX_PACKET_SIZE>::new(&mut buf1);
        let mut pipe2 = NetworkPipe::<MAX_TX_PACKET_SIZE>::new(&mut buf2);

        let (send_remote, recv_local) = pipe1.split();
        let (send_local, recv_remote) = pipe2.split();

        let matter_client = &self.matter_client;

        let kv = self.matter.kv(kv_store);

        let dm = InteractionModel::new(
            &self.matter,
            &self.crypto,
            &self.buffers,
            handler,
            &kv,
            state,
        );

        if resume {
            // The moral equivalent of the device rebooting with its storage
            // intact: re-hydrate the IM state, replay the persisted
            // subscriptions and deliver `LifecycleOp::Startup` to the handler.
            dm.startup().await?;
        }

        let responder = Responder::new_default(&dm);

        Ok(select4(
            async {
                Ok(matter_client
                    .run(
                        &self.crypto,
                        NetworkSendImpl(send_local),
                        NetworkReceiveImpl(recv_local, self.peer_addr),
                        NoNetwork,
                    )
                    .await?)
            },
            async {
                Ok(self
                    .matter
                    .run(
                        &self.crypto,
                        LossyNetworkSend {
                            send: NetworkSendImpl(send_remote),
                            lose: &self.lose_remote_tx,
                            lost: &self.lost_remote_tx,
                        },
                        NetworkReceiveImpl(recv_remote, self.peer_addr),
                        NoNetwork,
                    )
                    .await?)
            },
            responder.run::<4>(),
            dm.run(),
        )
        .coalesce()
        .await?)
    }

    /// Like [`run`](Self::run), but drives a custom [`ExchangeHandler`] on the
    /// remote (tested) instance instead of the Interaction Model data model.
    ///
    /// Useful for exercising non-IM protocols (e.g. BDX) over the established
    /// CASE session: pair it (via `select`) with a client flow that uses
    /// [`initiate_exchange`](Self::initiate_exchange).
    #[allow(dead_code)] // Only used by some of the test binaries that share `common`.
    pub async fn run_responder<H>(&self, handler: H) -> Result<(), Error>
    where
        H: ExchangeHandler,
    {
        self.init()?;

        let mut buf1 = [Vec::new(); 1];
        let mut buf2 = [Vec::new(); 1];

        let mut pipe1 = NetworkPipe::<MAX_RX_PACKET_SIZE>::new(&mut buf1);
        let mut pipe2 = NetworkPipe::<MAX_TX_PACKET_SIZE>::new(&mut buf2);

        let (send_remote, recv_local) = pipe1.split();
        let (send_local, recv_remote) = pipe2.split();

        let matter_client = &self.matter_client;

        let responder = Responder::new("test-responder", handler, &self.matter, 0);

        Ok(select3(
            async {
                Ok(matter_client
                    .run(
                        &self.crypto,
                        NetworkSendImpl(send_local),
                        NetworkReceiveImpl(recv_local, self.peer_addr),
                        NoNetwork,
                    )
                    .await?)
            },
            async {
                Ok(self
                    .matter
                    .run(
                        &self.crypto,
                        NetworkSendImpl(send_remote),
                        NetworkReceiveImpl(recv_remote, self.peer_addr),
                        NoNetwork,
                    )
                    .await?)
            },
            responder.run::<4>(),
        )
        .coalesce()
        .await?)
    }

    fn new_matter(dev_det: &'static BasicInfoConfig<'static>) -> Matter<'static> {
        #[cfg(not(feature = "std"))]
        use rs_matter::utils::rand::dummy_rand as rand;

        let matter = Matter::new(dev_det, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);

        matter.with_state(|state| {
            state.fabrics.add_with_post_init(|_| Ok(())).unwrap();
        });

        matter
    }

    fn init_matter(
        matter: &Matter,
        crypto: impl Crypto,
        local_nodeid: u64,
        remote_nodeid: u64,
        cat_ids: &NocCatIds,
        peer_addr: Address,
    ) -> Result<(), Error> {
        matter.reset_transport()?;

        Self::add_session(
            matter,
            crypto,
            local_nodeid,
            remote_nodeid,
            cat_ids,
            peer_addr,
        )
    }

    fn add_session(
        matter: &Matter,
        crypto: impl Crypto,
        local_nodeid: u64,
        remote_nodeid: u64,
        cat_ids: &NocCatIds,
        peer_addr: Address,
    ) -> Result<(), Error> {
        let mut session = ReservedSession::reserve_now(matter.transport(), crypto)?;

        session.update(
            local_nodeid,
            remote_nodeid,
            1,
            1,
            peer_addr,
            SessionMode::Case {
                fab_idx: NonZeroU8::new(1).unwrap(),
                cat_ids: *cat_ids,
            },
            None,
            None,
            None,
            None,
        )?;

        session.complete();

        Ok(())
    }
}

type NetworkPipe<'a, const N: usize> = Channel<'a, MatterRawMutex, Vec<u8, N>>;

struct NetworkReceiveImpl<'a, const N: usize>(Receiver<'a, MatterRawMutex, Vec<u8, N>>, Address);

impl<const N: usize> NetworkSend for NetworkSendImpl<'_, N> {
    async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), NetworkError> {
        let mut slot = self.0.send().await;

        slot.clear();
        slot.extend_from_slice(data).unwrap();

        slot.send_done();

        Ok(())
    }
}

struct NetworkSendImpl<'a, const N: usize>(Sender<'a, MatterRawMutex, Vec<u8, N>>);

/// A [`NetworkSend`] that drops (and counts) every packet while `lose` is set.
struct LossyNetworkSend<'a, S> {
    send: S,
    lose: &'a AtomicBool,
    lost: &'a AtomicUsize,
}

impl<S: NetworkSend> NetworkSend for LossyNetworkSend<'_, S> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), NetworkError> {
        if self.lose.load(Ordering::Relaxed) {
            self.lost.fetch_add(1, Ordering::Relaxed);

            return Ok(());
        }

        self.send.send_to(data, addr).await
    }
}

impl<const N: usize> NetworkReceive for NetworkReceiveImpl<'_, N> {
    async fn wait_available(&mut self) -> Result<(), NetworkError> {
        self.0.receive().await;

        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), NetworkError> {
        let slot = self.0.receive().await;

        let len = slot.len();
        buffer[..len].copy_from_slice(&slot);

        slot.receive_done();

        Ok((len, self.1))
    }
}
