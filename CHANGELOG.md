# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
* Breaking: the legacy `Error` and `ErrorCode` are gone, and `Error2` is now `Error` (#766)
  * Breaking: there is no error any more that all the others convert into. An application with `std` can return e.g. `anyhow::Error`, as the examples now do
  * Breaking: `to_error_code` of `ImStatusErrorCode` and `ImStatusCode` is gone
* Breaking: `rs-matter-stack` no longer returns the legacy `Error`. The run methods and `MatterStack::startup` return `RunError`, and log what failed (#766)
  * Breaking: the implementations of `NetStack`, `NetTcpStack`, `NetTcp`, `Mdns` and `GattPeripheral` return `NetworkError`, and those of `UserTask` and of the driver and task traits, e.g. `WifiDriver`, return `RunError`. Log the cause before returning a `RunError`, as it does not hold it
  * Breaking: `MatterStack::open_basic_comm_window` returns `CommWindowError`, `reset` returns `DmError` and `select_net_type` returns `NetworksError`
  * Breaking: a `SharedMdns` in the stack of another node than its own panics
  * Fix: `MatterStack::open_basic_comm_window` no longer fails when the window is open but the QR code cannot be printed
  * Fix: a node no longer ends when its network interfaces cannot be listed. It tries again after 5 seconds
* Breaking: `rs-matter-dm` no longer returns the legacy `Error`. The network controllers return `NetCtlError`, the OTA images the new `OtaError`, and the clients the error of their protocol, e.g. `ImClientError` for the OTA requestor (#765)
  * Breaking: `NetCtlError` has a one-byte `NetCtlErrorCode`, and is also the error of `NetCtlStatus` and `WirelessDiag`. `Busy` and `Unsupported` are new, and `Other` no longer holds an error
  * Breaking: the callbacks of `NetCtl::scan` and `supported_wifi_bands` return `ControlFlow<()>`, and that of `NetCtlStatus::last_network_id` returns any value
  * Breaking: the implementations of `OtaImages` and `OtaHttp` return `OtaError`, and those of `DiagLogsReceiver` return `BdxError`. A receiver ends the transfer with a status of its choice with `BdxErrorCode::Aborted`
  * Breaking: the hooks of a cluster return `DmError`, e.g. `Err(ImStatusErrorCode::ResourceExhausted.into())`. `CamAvError`, `CamAvSettingsError`, `ZoneError`, `PushAvError` and `WebRtcError` are gone, and `set_device_level`, `set_fan` and `set_device_color` no longer return `()` as their error
  * Breaking: a handler or a hook fails with a status code of its cluster by converting the generated enum, e.g. `Err(StatusCode::Busy.into())`. `cluster_status` and `set_cluster_status` of `AttrDetails` and `CmdDetails` are gone, and their `status` takes a `Status`
  * Breaking: `ImErrorCode` and `ImClientErrorCode` keep the status code of the cluster that the peer failed with, as one of `ClusterSpecific..` rather than `Status(Failure)`. `StatusCode::from_cluster_status` of the generated enum gives its name. `ImStatusErrorCode` no longer converts to `ImError`
  * Breaking: `ReportDataHandler::handle_report` returns `DmError` rather than a bare `ImStatusErrorCode`
  * Breaking: the legacy `Error` no longer converts to `DmError` and `RunError`, nor the legacy `ErrorCode` to `ImStatusErrorCode`
  * New: `ScError` converts to `ImClientError`, with the new code `Session` when the session for a request could not be established
  * Fix: `ScanNetworks` is answered with `BUSY` while the node is commissioned over Bluetooth and cannot scan, and a failure of the platform with the networking status `UnknownError`. Both were `FAILURE`
  * Fix: a scan that fails after its first results no longer looks like a successful one
  * Fix: the Wi-Fi controllers for wpa_supplicant and NetworkManager no longer report a connection when D-Bus fails, and no longer wait for a change without a pause
  * Fix: a network controller that cannot tell its status no longer ends the connection manager
  * Fix: the time synchronization client no longer asks again for a time that it got but could not store
  * Fix: the Push AV Stream Transport commands fail with the status codes of the cluster, e.g. `InvalidURL`. Those that allocate, modify, activate or trigger a transport fail with `InvalidTime` when the node does not know the time
  * Fix: the colour attributes keep the last colour that the device took when `set_device_color` fails, rather than the requested one
* Breaking: `rs-matter-im` and `rs-matter-respond` no longer return the legacy `Error`. The Interaction Model answers a request that fails with a status, and `InteractionModel::handle` returns only the `TransportError` of an exchange that failed (#764)
  * Breaking: `ExchangeHandler::handle` returns `TransportError`. A handler answers its peer itself, and logs what else went wrong
  * Breaking: `EventEmitter` and the generated `emit` and `emit_for` return the new `EventError`. It does not convert to `DmError`, as a handler emits an event when its work is done: log it
  * Breaking: `InteractionModel::run`, `Responder::run` and `DefaultResponder::run` return `RunError`, `InteractionModel::startup` and `factory_reset` return `DmError`. `NetworkError` converts to `RunError`, so these can be joined with `async { Ok(matter.run(..).await?) }`
  * Breaking: `FailSafe::expire` and `check_failsafe_timeout` no longer return a `Result`, and `HandoverErrorCode::Persist` is gone
  * Fix: a message that cannot be decoded, or that is not expected, is answered with `INVALID_ACTION`, rather than leave the peer to time out. Nothing of it is processed
  * Fix: the status for the invalid data of an attribute is `CONSTRAINT_ERROR`, and for a missing or mistyped field of a command `INVALID_COMMAND`, as the specification asks
  * Fix: an ACL write and `AddNOC` no longer fail after the change is made, when its event cannot be recorded
  * Fix: a fabric that is removed while it has the fail-safe armed no longer ends `InteractionModel::run`
  * Fix: a read no longer fails when its attributes fill a message to the last byte
  * Fix: an attribute or an event that is too large for a message ends the read with `FAILURE`, rather than with empty reports without end
  * Fix: a command whose response is too large gets the status `FAILURE`, and the other commands of the request go on
  * Fix: an item of a list that fails gives the attribute its status, rather than end the list there
  * Fix: the Groups commands that change the groups of an endpoint now report the `GroupTable` attribute of Group Key Management to its subscribers
  * Fix: `CurrentSubscriptionsForFabric` of `DeviceLoadStatus` also counts the subscription that is being reported on
* Breaking: `rs-matter-node` and `rs-matter-onboard` no longer return the legacy `Error`. `Commissioner` returns the new `CommissionError`, the certificate generators next to it return `CertError`, and the methods of `Matter` return the error of what they do, e.g. `NetworkError` for `run` and `PersistError` for `startup` (#763)
  * New: a commissioner can tell why a commissioning failed, e.g. a wrong passcode (`CommissionErrorCode::Session(ScErrorCode::NotAuthenticated)`) from a device that has no room for another fabric (`NocRefused`)
  * Breaking: to join `Matter::run` with tasks that return another error, convert its error first, e.g. `async { Ok(matter.run(..).await?) }`
  * Breaking: `Matter::close_comm_window`, `InteractionModel::close_comm_window` and `Rtc::set_trusted_time_source` no longer return a `Result`
  * Breaking: `Matter::suspend_commissioning` returns the error of its closure, which has to convert from `HandoverError`
  * Breaking: `GroupMembership::is_member` returns `DmError`
  * Breaking: the legacy `Error::is_peer_unresponsive` is gone. `TransportError`, `ScError`, `ImClientError`, `BdxError` and `CommissionError` have it
  * Fix: the Trusted Time Source is cleared in storage too when its event cannot be emitted
* Breaking: `rs-matter-sc` and `rs-matter-bdx` return errors of their own rather than the legacy `Error`. CASE, PASE and the other Secure Channel messages return `ScError`, opening a commissioning window returns `CommWindowError`, and a BDX transfer returns `BdxError` (#762)
  * New: a PASE initiator can tell a wrong passcode (`ScErrorCode::NotAuthenticated`) from a peer that is busy (`StatusBusy`), and a BDX transfer that the peer ended has its status (`BdxErrorCode::Status`)
  * Breaking: `ScStatusCode` replaces `SCStatusCodes`. It is `Success`, `CloseSession`, or `Error` with one of the new `ScStatusErrorCode`. `BdxStatus` is now `BdxStatusErrorCode`
  * Breaking: the implementations of `AsyncScHandler` return `ScError`, and those of `BdxHandler` return `BdxError`
  * Breaking: `Pase::check_comm_window_timeout`, `close_comm_window` and `record_pake_failure` no longer return a `Result`
  * Breaking: `CaseSetups` moved from `rs-matter-transport` to `rs-matter-sc`, and the `case-responder-only` feature of `rs-matter-transport` is gone. That of `rs-matter` stays
  * Fix: a malformed message during a CASE or PASE handshake, or a BDX transfer, is answered with a status, rather than leave the peer to time out
  * Fix: a PASE initiator no longer answers the status report with which the peer ends the handshake
  * Fix: commissioning tries again when the node answers `BUSY` to CASE
  * Fix: a resumption ID of the wrong length in a Sigma2 no longer makes the initiator panic
  * Fix: a success report of another protocol no longer completes a CASE or PASE handshake
  * New: `BdxReader::abort` and `BdxWriter::abort` end a transfer with a status. OTA images and Diagnostic Logs use it when the application fails
* New: `transport::network::paftp::Paftp`, the platform-neutral part of commissioning over Wi-Fi Public Action Frames (PAF), for both the commissioner and the commissionee (#756). `paftp::wpa_supp` is its driver for Linux, over the D-Bus API of a wpa-supplicant built with `CONFIG_NAN_USD`
  * Breaking: `Address` has a new variant, `Address::Paf`
* Breaking: `rs-matter-transport` returns errors of its own rather than the legacy `Error`. The networks (UDP, TCP, BTP) and mDNS return `NetworkError`, the exchanges and the sessions return `TransportError`, the message headers return `PacketError`, and the IM client returns `ImClientError` (#760)
  * Breaking: the implementations of `NetworkSend`, `NetworkReceive`, `NetworkMulticast`, `TcpNetworkSockets` and their sockets return `NetworkError`. An error of the operating system or the driver is `NetworkErrorCode::Platform`
  * Breaking: `Exchange::send_with` takes a closure with any error type that `TransportError` converts to. When its result is used with `?`, the closure has to name its error, e.g. `Ok::<_, ImClientError>(..)`
  * Breaking: `TransportErrorCode::ResourceExhausted` replaces `NoSpaceSessions` and `NoSpaceExchanges`
  * Breaking: a BLE scan that does not find the device fails with `NotFound`, rather than `NoNetworkInterface`
  * Breaking: the `bluer` feature of `rs-matter-utils` is gone. That of `rs-matter` stays
  * New: the IM client reports the status of the peer as it is, as `ImClientErrorCode::Status(..)`. Before, a status without a legacy code of its own became `Failure`. An exchange that failed is one of the `ImClientErrorCode::Transport..` codes
  * Breaking: the errors of the IM, the TLV, the buffers, the crypto and the storage do not convert to `TransportError`, and neither `TransportError` nor `ImClientError` converts to `DmError`. The code that meets one decides whether to handle it, to answer with a status, or to end the exchange
  * Fix: a packet that cannot be encoded is dropped, rather than ending the transport
* Breaking: the cluster handlers return `DmError` rather than the legacy `Error`: the handler traits that `codegen` generates, and the traits that a handler calls to answer a request, such as `ModeSelectHooks`, `GenDiag` and `WifiDiag`. A handler fails with a status: `Err(ImStatusErrorCode::ConstraintError.into())` (#754)
  * Breaking: `Handler::lifecycle` and `HandlerContext::broadcast_lifecycle` return `DmError`
  * Breaking: `Handler::run` returns the new `RunError`, which has a single code, `Failed`. `DmError`, `PersistError` and `NetworkError` convert to it, so `?` still works
  * Breaking: `Transaction::accessor`, `Transaction::peer_node_id` and `Accessor::for_operation` return `DmError`. `Transaction::with_state` takes a closure with any error type that `DmError` converts to, and replaces `with_state_ex`
  * Fix: when the session of a request goes away while a handler uses it, the Interaction Model ends the request, rather than go on with its other paths. `Transaction::with_state` reports it as `DmErrorCode::NoTransaction`
  * Fix: the peer gets the status that a handler fails with, also when it has no legacy `ErrorCode`, e.g. `TIMEOUT`. It was `FAILURE` (#754)
  * Breaking: `HandlerInvoker::read`, `write` and `invoke` return `DmError`
  * Breaking: `LitIcd::persist_counter` returns `PersistError`
  * Fix: `QueryImage` answers `RESOURCE_EXHAUSTED` when the image URI is too long, rather than no status
* Fix: BTP selects version 4 when the peer offers other versions too, and refuses a peer which does not offer it (#755)
* Fix: the `StepColorTemperature` command of Color Control no longer panics when its bounds are out of the range of the device (#758)
* Fix: `max-groups-per-fabric-8` gives 8 groups per fabric rather than 9. A fabric stored with 9 groups can no longer be loaded after the update, and is skipped (#752)
* Breaking: the supported Matter specification version is now 1.6.1, and the clusters are generated from its IDL. A node with a Groups or a Binding server now needs the Groupcast cluster on its root endpoint (#749)
* The `DEV_TYPE_*` constants have the device type revisions of Matter 1.6.1. Most of the new revisions require the Groupcast cluster on the root endpoint (#749)
* Fix: the `GroupcastTesting` event for a group command which the ACL denies has the result `Success` with `AccessAllowed` false, rather than `FailedAuth`. `AccessAllowed` is null for a group without endpoints (#749)
* Fix: the changes of the attributes with the Changes Omitted quality, such as `GroupKeyMap`, `NOCs`, `UpTime` and the diagnostics counters, are not reported to subscribers. The attributes are still in the priming report (#749)
  * New: `Quality::CHANGES_OMITTED` for such attributes
  * Breaking: `expand_read` takes a `changes_only` argument, which leaves them out
* Fix: the `Key` field of the Groupcast cluster's `JoinGroup` and `UpdateGroupKey` needs the Administer privilege, or the command fails with `UNSUPPORTED_ACCESS` (#749)
* The `groups` feature now has 5 groups per fabric by default rather than 4, so that `MaxMembershipCount` of the Groupcast cluster is at its minimum of 10 (#749)
* New: `root_endpoint!` takes additional clusters after a `;`, e.g. `root_endpoint!(eth, acl(aux); my_groupcast_cluster)` (#749)
* New: group messages with a privacy-encoded header (Security Flags `P`) are accepted: the header is revealed with the privacy key of the group key that decrypts the message. The CHIP SDK sets `P` on every group message it sends, so its groupcast commands were dropped before. New `transport::privacy` module, and `PlainHdr::set_privacy` (#749)
* Fix: the futures of `AvahiMdns` are on the heap, so that the examples built with `--features avahi` no longer run out of bump memory (#751)
* Fix: `AvahiMdns` and `ResolveMdns` register their services again when the daemon restarts, and `ZeroconfMdns` retries failed registrations (#740)
* New: for a bitmap field of several bits, `codegen` also generates a constant for each bit: `OperationalStatus::LIFT` of Window Covering now comes with `LIFT_BIT1` and `LIFT_BIT2`. This also changes how `Debug` prints such bitmaps (#741)
* Fix: `astro-dnssd` skips host lookups when browsing and resolves addresses off the Matter executor, using the discovery interface on Apple platforms (#738)
* Fix: `Vec::resize` fills a `Vec` of bytes with a `memset` (#739)
* Fix: `NocGenerator` and `IcacGenerator` accept CA certificates without a fabric ID (#734)
* Fix: CASE refuses an ICAC with a malformed fabric ID (#734)
* Fix: opening several commissioning windows during non-concurrent commissioning no longer runs out of bump memory (#736)
* Fix: reopening a commissioning window on a device with a saved Thread or Wi-Fi network keeps BLE running during non-concurrent commissioning (#732)
* Fix: `Matter::factory_reset` resets the reboot count too, in memory and in the key-value store (#729)
* Breaking: `rs-matter-stack`'s `Options::reports` takes a `ReportDataHandler` for the reports of the node's own subscriptions; `RunOptions` has a `Reports` type, which `into_parts` returns (#726)
* Fix: `AddOrUpdateWiFiNetwork` answers `CONSTRAINT_ERROR` for an SSID or credentials of an invalid length (#724)
* Fix: `AddOrUpdateThreadNetwork` answers `OutOfRange` for a dataset that is malformed or lacks the channel, PAN ID, extended PAN ID or network key, and `CONSTRAINT_ERROR` for one over 254 bytes. The `Thread` store refuses such a dataset too (#724)
* New: the IPK (group key set ID 0) holds up to 3 epoch keys, set with `KeySetWrite`; CASE responder accepts any of them and initiator sends Sigma1 with the second newest (#719)
  * Breaking: `Fabric::ipk` is now `Fabric::ipks`; `Fabric::is_dest_id` and `Fabrics::get_by_dest_id` are now `get_keyset_by_dest_id`
* Fix: `KeySetWrite` answers `INVALID_COMMAND` for `CacheAndSync`, which is not supported (#719)
* Breaking: `Networks`, `WirelessNetwork` and their helpers return `NetworksError`, now an error type with a `NetworksErrorCode` (#720)
  * Breaking: the closures given to `Networks` and `HandoverNetworks::for_each` no longer fail; those that iterate return `ControlFlow<()>`
  * Breaking: `Persist::run` and `FabricPersist::run` return `PersistError`
  * Fix: `CommissioningComplete` answers `FAILURE` when the networks do not fit in their storage buffer, rather than no status
* Fix: a reliable message over UDP which nobody takes in time is dropped without an ACK, so that its sender retransmits it, rather than holding up all other messages (#723)
* Fix: MRP retransmissions use a random jitter, so that nodes which send at the same moment do not retransmit in lockstep (#723)
* New: several nodes on the same host can share one built-in mDNS responder, `SharedBuiltinMdns`. Each node is served while it runs, and one of them at a time runs the responder for all; in the stack, each stack gets a `SharedMdns` with its own node (#722)
* Breaking: embassy-sync 0.9. The sync primitives take a raw mutex that implements `ScopedRawMutex` and `ConstInit` from `mutex-traits`, rather than embassy-sync's `RawMutex` (#718)
  * Breaking: locking a blocking `Mutex` again from within its `lock` panics with embassy-sync's raw mutexes and with rs-matter's `NoopRawMutex`
  * Breaking: the blocking `Mutex::lock` hands out `&mut T`, so the `Cell`s and `RefCell`s inside rs-matter's mutexes are gone: `AttrDetails::cluster_status` and `CmdDetails::cluster_status` are `CellMutex<Option<NonZeroU8>>`, `NetCtlStateMutex` is `Mutex<NetCtlState>`, and `SharedKvBlobStore::new` and `UnitTestingHandler::new` take a mutex of the data itself
  * Breaking: without `send-sync`, `MatterRawMutex` is rs-matter's own `sync::blocking::raw::NoopRawMutex` rather than embassy-sync's. It works the same, with less code at each lock site
  * New `sync::blocking::CellMutex` for `Copy` data, with the API of `Mutex`: a plain `Cell` without `send-sync`, so its locks need no check, and a `Mutex` with `send-sync`
* Breaking: `rs-matter-node-core` reports an error for each of its modules, rather than the legacy `Error`. `fabric.rs` and `acl.rs` report `FabricError`, `failsafe.rs` reports `FailSafeError`, and `CommissioningHandover::validate` reports `HandoverError` (#716)
  * Breaking: the functions that only load or store report `PersistError`
  * Breaking: `Fabric::acl_add_init`, `Fabric::acl_update_init`, `FailSafe::disarm_with` and `CommissioningHandover::with_pending` return the error of the closure they are given.
  * Breaking: `Fabric::is_dest_id` returns `Result<bool, FabricError>`, rather than `NotFound` when the destination ID does not match
  * Breaking: `Fabrics::add_load` returns nothing. It never failed: it logs a fabric that cannot be loaded, and skips it
  * Breaking: the unused `failsafe::IMError` is removed
  * New: `FabricError` and `FailSafeError` convert to `DmError`
  * `AddNOC` and `UpdateNOC` answer a certificate that verifies but cannot be read with `FAILURE`, rather than `NOT_FOUND`. `CSRRequest`, `AddNOC` and `UpdateNOC` answer a crypto or cert backend that runs out of memory with `FAILURE`, rather than `RESOURCE_EXHAUSTED`. No other status sent to a peer changes
  * `Fabrics::add_with_acl` on a full fabric table fails with `NocFabricTableFull`, rather than `ResourceExhausted`
* New: a node whose Wi-Fi or Thread network is configured by other means than Matter can run without the Network Commissioning cluster: `MatterStack::run_wifi_no_net_comm` and `run_thread_no_net_comm`, with `wifi_no_net_comm_root_endpoint` and `thread_no_net_comm_root_endpoint`. Their drivers (`WifiNoNetCommDriver`, `ThreadNoNetCommDriver`) give only the diagnostics, no network controller. `rs-matter-dm` adds the `wifi_no_net_comm` and `thread_no_net_comm` tokens of `root_endpoint!` and `clusters!`, and `wifi_no_net_comm_handler` and `thread_no_net_comm_handler`
* Fix: soundness and robustness fixes from a review of the `unsafe` code
  * Fix: `Vec`'s `IntoIter` dropped elements twice when the `Drop` of one panicked
  * Fix: `IfMutexGuard` and `IfMultiMutexGuard` were `Sync` for data that is not `Sync`
  * Fix: the AES-CCM `encrypt_in_place` of the mbedtls backend did not check that `data_len` plus the tag does not overflow
  * Fix: the AES-CCM backends return `InvalidInput` for a message longer than AES-CCM takes (65535 bytes), rather than panic (mbedtls, openssl) or return `BufferTooSmall` (rustcrypto)
  * Fix: `Vec::extend_from_slice` overflowed on a long slice of a zero-sized type
  * Fix: `Maybe::try_reinit` is `none` after a failed initializer whatever it left in the slot
  * Fix: `rs-matter-stack`'s `Bump` logs an allocation outside its lock, which is a critical section with `send-sync` on bare metal
  * Fix: `MbedtlsEntropy::add` and `add_weak` registered the source on a copy of the context
  * Fix: `clone` and `finish_current` of the mbedtls HMAC panicked
* Breaking: `KvBlobStore` and `Persist` report the new `PersistError` rather than the legacy `Error` (#713)
  * Breaking: an implementation of `KvBlobStore` returns `PersistError`
  * Breaking: `Persist::store`, `Persist::load` and `load_logged` return the error of the closure they are given, which a `PersistError` must convert into. `Persist::store_tlv`, `load_tlv` and `remove` return `PersistError`
  * Fix: when a cluster handler stores a value with a strict `Persist`, the IM now reports a full storage as `RESOURCE_EXHAUSTED`, and a value too large for the buffer of `Persist` as `FAILURE`. Both used to drop the exchange without a reply
  * Fix: `MemKvBlobStore::load` returns `BufferTooSmall` for a value larger than the buffer, rather than panicking
  * New: `Error::new_with_source`, which creates an error for an error of another kind, and keeps it as the source with `alloc` and `backtrace`
* New: `GenDiag::active_hardware_faults` reports the device's active hardware faults; `GenDiagHandler` now serves `ActiveHardwareFaults` (empty by default) (#710)
* Breaking: the builders that `codegen` generates for the cluster structs (their field methods, `push` and `end`) return `TlvError` rather than the legacy `Error`. A function that returns `Result<_, DmError>` and ends on a builder call converts its result, e.g. `Ok(builder.end()?)` (#709)
  * Breaking: the closures that build a request return `TlvError`: those of `ImClient::read_with`, `write_with`, `invoke_with` and `subscribe_with`, of `read_attr`, `read_attr_with`, `write_attr` and `invoke_cmd`, of `Exchange::group_invoke_with`, and the `request` closure of the command methods of the generated cluster clients. A closure written as `Ok(x?)` returns `x` instead
  * Breaking: the closures that write the data of an event return `TlvError`: those of `EventEmitter::emit_event`, `OwnEventEmitter::emit_own_event`, `Events::push` and the generated `emit_for` and `emit`
* Breaking: `IMStatusCode` is renamed `ImStatusCode` and split in two, so that a type which holds a failure cannot hold `Success`. The new `ImStatusErrorCode` has every status except `Success`. `ImStatusCode` is an enum of `Success` and `Error(ImStatusErrorCode)` (#708)
  * Breaking: `ImErrorCode::Status` and `DmErrorCode::Status` hold an `ImStatusErrorCode`. A handler returns e.g. `DmErrorCode::Status(ImStatusErrorCode::UnsupportedAttribute)`
  * Breaking: `ImStatusCode` has no `#[repr(u8)]`, so `status as u8` no longer gives the value on the wire. Use `ImStatusCode::to_u8`. `ImStatusErrorCode` keeps `#[repr(u8)]`, and `as u8` on it gives the wire value
  * Breaking: an `ErrorCode` or `Error` no longer converts to `ImStatusCode`.
  * New: `ImStatusCode::error` returns the failure, or `None` for `Success`. `ImStatusCode::result` returns `Ok(())` for `Success` and `Err` with the failure otherwise, for use with `?`. `ImStatusCode` converts from an `ImStatusErrorCode` and from a `Result<(), ImStatusErrorCode>`
  * New: an `ImStatusErrorCode` converts to `ImError` with `?`. `rs-matter-dm-core` re-exports `ImStatusErrorCode` next to `ImStatusCode`
  * No status sent to a peer changes
* Fix: `rs-matter-stack` compiles the operational stack once also in a firmware that runs both `run` (`run_thread`, `run_wifi`) and `run_*_oper`, rather than twice since #700 (#707)
* Fix: `ConnectNetwork` retries a failed connect too, within `NetCtl::connect_max_time_seconds`, and cancels an attempt still running then, so `NetCtl::connect` is one attempt and needs no retries of its own (#705)
  * Breaking: `connect_with_retries` takes the pauses between the attempts and an optional timeout; `ConnectNetwork` uses `CONNECT_NETWORK_DELAYS_MS`
  * The wireless manager waits after a round in which it could connect to none of the networks, starting with 1 s and doubling up to 5 min, rather than starting the next round at once
  * The NetworkManager, wpa_supplicant, OTBR and Windows controllers give up an attempt after 20 s rather than 30 s, so that it ends before that time with their own error
  * `NetCtlWithStatusImpl` records an attempt as `OtherConnectionFailure` until it ends, so that one cancelled before stays recorded as failed
* Breaking: `rs-matter-dm-core` reports the crate-local `DmError` from `Handler::read`, `write` and `invoke` (and the same of `AsyncHandler`) rather than the global `Error`. `DmErrorCode` holds the TLV codes (`TlvMalformed`, ..., `TlvNoSpace`) and `Status(IMStatusCode)`, the status to report to the peer (#703)
  * Breaking: a hand-written handler returns e.g. `DmErrorCode::Status(IMStatusCode::UnsupportedAttribute)` where it returned `ErrorCode::AttributeNotFound`. No status sent to a peer changes
  * Breaking: `AttrDetails::check_dataver`, `AttrDetails::cluster`, `Cluster::read`, `ArrayAttributeWrite::new` and the `TryFrom` impls of `attribute_enum!`, `command_enum!`, `event_enum!` and of the generated `AttributeId`, `CommandId` and `EventId` return `DmError`. `Reply`, `ReadReply`, `InvokeReply` and `ArrayAttributeRead::new` return `TlvError`. Code that returns their result where a `Result<_, DmError>` is expected converts it, e.g. `Ok(writer.complete()?)`
  * New: `rs-matter-dm-core` re-exports `IMStatusCode`
  * The values of `TlvErrorCode` move to `0x02`-`0x08`, out of the way of `IMStatusCode::Success` and `Failure`. `TlvErrorCode` declares `UnexpectedNull` before `NoSpace`
* The wireless manager waits after a round in which it could connect to none of the networks, starting with 1 s and doubling up to 5 min, rather than starting the next round at once
* Fix: `WebRtcProvHandler` frees a session the camera ends with `OutboundWork::End`, rather than waiting for an `EndSession` (#699)
* New: feature `error-location`. Each error records where it was created and where it was converted after that, up to 4 places (`max-error-locations-3`, `-2` and `-1` lower it), and `Debug` and `defmt` print them (#702)
  * New: `error_from!`, for the conversions between the errors of the crates
* The IM logs a failed attribute or command path, and an invalid request, with `debug!` rather than `error!`, unless the node itself failed (`FAILURE` or `NoMemory`). The transport logs a dropped message, and the crypto backends and `rs-matter-cert` input they cannot use, with `debug!`. The CASE and PASE responders log a failed handshake with `warn!` rather than `error!`, and the commissioner logs a failed commissioning, with its step, with `warn!` (#702)
* Breaking: `rs-matter-im-core` reports the crate-local `ImError` rather than the global `Error` where a client reads a peer's response. `ImErrorCode` has two codes: `Status(IMStatusCode)`, the peer's status as it is (never `Success`), and `InvalidResponse` (#701)
  * Breaking: the request accessors (`ReadReq`, `SubscribeReq`, `InvReq`, `WriteReq`, `ReportDataReq`), the request builders, `StatusResp::write` and `SubscribeResp::write` return `TlvError`. The response helpers (`ReportDataResp::attrs`, `WriteResp::statuses`, `InvokeResp::responses` and `statuses`) return `ImError`
  * Breaking: `ImClient` and its chunk traits (`ImReadChunk`, `ImInvokeChunk`, `ImWriteHandle`) have an associated `Error: From<ImError>`, which `read_attr`, `read_attr_with`, `write_attr`, `invoke_cmd`, `complete_invoke` and the generated `<Cluster>ClientView` return. `rs-matter-transport` sets it to `ImClientError`
  * Breaking: the closures of `CmdDataBuilder::data` and `AttrDataBuilder::data` are generic over their error, like `TLVBuilder::with`. A closure written as `Ok(x?)` or `x.map_err(Into::into)` returns the TLV call instead
  * Breaking: `GenericPath::not_wildcard` returns an `Option`
  * A peer's `Success` in place of the data asked for is reported as `InvalidResponse` rather than `Failure`, and an attribute value that `read_attr` cannot decode as `InvalidResponse` rather than its TLV code.
  * New: `im::cmd_response`, which decodes the single response of an Invoke, for the response handles that `codegen` generates
* Fix: `rs-matter-stack` compiles the operational stack once rather than twice in a firmware that runs both `run_*_oper` and `run_*_no_coex` (#700)
* New: `NetStack::run_native` - restores the access to the native operational network stack for e.g. access to TCP sockets, DNS and so on (#700)
* Breaking: `rs-matter-crypto` reports the crate-local `CryptoError` rather than the global `Error`, including in the `Crypto` traits (#682)
  * The mbedtls backend reports an allocation failure as `CryptoErrorCode::NoMemory` rather than panicking, and the IM answers it with `RESOURCE_EXHAUSTED`
  * The mbedtls and openssl backends report a buffer too small for an encrypted message as `CryptoErrorCode::BufferTooSmall` rather than panicking
  * Fix: an invalid key, point or scalar is reported as `CryptoErrorCode::InvalidInput` rather than panicking. The mbedtls and openssl backends check scalars and secret keys on import, as RustCrypto does, and no backend panics when asked to write the point at infinity
* Breaking: `rs-matter-pairing` and `rs-matter-cert` report the crate-local `PairingError` and `CertError` rather than the global `Error` (#682)
  * Fix: `QrPayload::as_str` reports a buffer that is too small rather than panicking
  * Breaking: `QrLuma::scan` returns an `Option`, and `FileAttestationTrustStore::from_directory` a `std::io::Error`
* Breaking: the crate-local errors (`TlvError`, `CryptoError`, `PairingError`, `CertError`) are newtypes over the generic `Error`, defined with the new `error_type!` macro, so that a crate can convert the errors of the crates below it with `?`. They dereference to it (#682)
  * New: `Error::convert`, which converts an error into one with another code and, with `alloc` and `backtrace`, keeps it as the source
* Fix: a CASE responder answers a Sigma3 whose signature has a wrong length with `INVALID_PARAMETER`, rather than dropping the exchange (#682)

## [0.5.1] - 2026-11-29
* Fix: when the subscription table is full, a new subscription takes the place of the oldest one of a fabric with at least two more subscriptions than its own (#696)
* Fix: a subscriber replacing its subscriptions over a new session aborts a report to it still in flight over the old one, which held back all other reports (#696)
* Fix: without the `groups` feature, Group Key Management keeps one group key set besides the IPK and one group key map entry per fabric (#696)
  * Fix: a whole GroupKeyMap write is limited by `MaxGroupsPerFabric`, not `MaxGroupKeysPerFabric`

## [0.5.0] - 2026-11-27
* Fix: four security issues, reported by Joseph Telaak (Pulzar) and Dickson Wu (CertiK) through the CSA. See the [security advisories](https://github.com/project-chip/rs-matter/security/advisories) (#650, #689, #717)
* Breaking: the `mbedtls` feature uses `mbedtls-rs-sys` 0.4
* All crypto backends now use a template based CSR logic that is crypto-independent (#693)
* Breaking: the `rustcrypto` and `mbedtls` features no longer enable `alloc`, and `openssl` enables `std` instead. Enable `alloc` to keep the large CASE buffers on the heap (#693)
* Fix: `rs-matter-stack` keeps 3 subscriptions per fabric by default, the minimum of the spec, rather than 3 in total (#691)
  * New: features `max-subscriptions-64` (`rs-matter-stack`) and `stack-max-subscriptions-64` (`rs-matter`)
* Fix: Basic Information, General and Software Diagnostics, Thread and Wi-Fi Network Diagnostics, Time Synchronization and Power Source declare only the events they emit (#691)
  * New: `sw_diag::Options::SOFTWARE_FAULT` (`sw_diag(software_fault)`), for an application that emits `SoftwareFault`
* Fix: deviations from the spec found with the Matter Test Harness (#690)
  * Fix: a Network Commissioning command that sets the `Breadcrumb` reports the change of the General Commissioning attribute
  * Fix: `OpenCommissioningWindow` and `OpenBasicCommissioningWindow` fail with `Busy` while the fail-safe is armed
  * Fix: `ScanNetworks` ignores the SSID on Thread, takes an empty SSID on Wi-Fi as an undirected scan, and always sends its results list, even an empty one
  * Fix: `RemoveFabric` drops a trusted root staged by `AddTrustedRootCertificate` that no operational certificate uses
  * Fix: a fail-safe context ends `MaxCumulativeFailsafeSeconds` after it was created, however often it is re-armed. New: `FailSafe::set_max_cumulative_secs`
  * Fix: the Access Control cluster declares only the events it emits
  * Fix: the operational mDNS record carries the `DUMMY` TXT key only when it would otherwise be empty
  * Breaking: `DEFAULT_MAX_PATHS_PER_INVOKE` is 1 again: more needs the General Diagnostics `DMTEST` feature and chunked Invoke responses, which rs-matter does not have yet
* Fix: Push AV Stream Transport and Scenes reject options and extension field sets with a string that is not valid UTF-8, rather than storing them and sending them back (#690)
* Fix: PASE and CASE acknowledge the peer's message before their crypto, so that the peer does not retransmit it while a slow MCU computes the reply (#688)
  * New: `Exchange::flush`
* New: fuzz targets in `fuzz/` for the parsers, the transports and whole nodes fed with messages, which CI runs for a minute each, and for ten minutes nightly (#689)
* Fix: with more than 64 instances of a service on the network, the Avahi mDNS backend stalled its D-Bus connection, and every later resolve and browse failed until a restart (#687)
  * Fix: an Avahi browser is freed also when setting it up fails
* Fix: with non-concurrent commissioning, `rs-matter-stack` goes back to BLE when the commissioning fails after the handover (the fail-safe expires), and a failed network connect after the handover no longer ends the stack (#686)
  * New: `Options::comm_policy`, the `CommPolicy` of the run methods, e.g. to open a commissioning window once the last fabric is removed
  * Breaking: `RunOptions` has a `CommPolicy` type, which `into_parts` returns
* Fix: `invoke_cmd`, and the generated client methods for commands without a response, return the command's status as an error rather than `Ok` (#685)
* Fix: messages get their counter when sent, not when queued, so they leave in counter order (a standalone ack overtook a slow Sigma2, failing CASE) (#684)
  * Fix: no standalone ack for a duplicate while our reply, which acknowledged it, waits to be retransmitted
  * Fix: as with CHIP and matter.js, a unicast window starts empty and is cleared by a jump past it; it holds 32 counters, as the spec says
  * Breaking: `ReliableMessage::pre_send` and `ExchangeState::pre_send` take an `Option` counter; `RetransEntry::get_msg_ctr` returns an `Option`
* Fix: `ScanNetworks` reports only the scan results that fit in its response, rather than failing when there are more. `NetCtl::scan` should report the strongest networks first (#683)
  * New: `TLVBuilderParent` is implemented for `&mut T`
* New: `Matter::remove_fabric`, which removes a fabric as the `RemoveFabric` command does, for a node that removes one by itself, such as when its user asks for it on the node's own user interface; the `RemoveFabric` handler uses it too (#681)
* Breaking: `rs-matter-tlv` reports the crate-local `TlvError` rather than the global `Error`, including in `FromTLV`, `ToTLV`, `TLVWrite` and `TLVBuilder`. It converts to `Error`, so `?` into a `Result<_, Error>` still compiles. The second step of the error refactor (#679)
  * Breaking: code that returns the result of a TLV call where a `Result<_, Error>` is expected converts it, e.g. `Ok(tw.end_container()?)` in the closures given to `data` and `emit_event`, or `Ok(builder.set(value)?)` at the end of an attribute read
  * `TLVWrite::str_cb`, `TLVWrite::utf8_cb` and the `with*` methods of the TLV builders are generic over the error of their closure
  * With `alloc` and `backtrace`, an error converted into `Error` is kept as its source unless backtraces are disabled at run time, and `Debug` prints the code and the backtrace of both
* New: with a `large-buffers-*` feature, `MatterBuffers` holds a few large buffers next to the UDP-sized ones, and only TCP exchanges take a large one: for their reports and invoke responses, and for a request larger than a UDP message (#678)
  * Breaking: the Interaction Model and the BDX handlers take a `ByteBuffers` pool, which hands out buffers of the length asked for, rather than a `Buffers<IMBuffer>`; `ChainedBuffers` makes one pool of two
  * Breaking: `MatterBuffers<N, NL>` moved from `transport::exchange` to the root of `transport`, and is a struct of `N` UDP-sized buffers (`UdpBuffer`) and, with a `large-buffers-*` feature, `NL` large ones (`DEFAULT_LARGE_BUFFER_POOL_SIZE`, 2, by default), rather than an alias of `PooledBuffers`
  * New: the `max-large-im-buffers-*` features of `rs-matter-stack` (`stack-max-large-im-buffers-*` in `rs-matter`), the number of its large IM buffers; 2 by default
  * The OTA provider and the Diagnostic Logs handler take buffers as large as their largest BDX block, UDP-sized except over TCP. New: `BdxDownloadResponder::max_block_size` and `max_tx_block_size`
* Fix: a subscription keeps its request in a buffer of its own, of `SUBSCRIPTION_BUFFER_SIZE` (256 bytes), rather than in one of the IM buffers for its whole life. A larger request is kept without its data version filters, which only matter for the priming report (#677)
  * Fix: the priming report of a larger request honours its data version filters too, as it reads the request as received rather than the kept copy
  * Fix: a subscription report which finds no free buffer is retried later, like any other failed report, rather than dropping the subscription
  * New: a command with the Large Message quality (`CaptureSnapshot`, the WebRTC, Push AV and TLS commands) is answered `INVALID_TRANSPORT_TYPE` over a session that does not carry large messages; `Access::LARGE_MESSAGE` marks such commands
  * Breaking: `expand_invoke` takes whether the session carries large messages
  * The default `CapabilityMinima::subscribe_paths_supported` is `SUBSCRIBE_PATHS_SUPPORTED` (5 rather than 3): the paths that fit in `SUBSCRIPTION_BUFFER_SIZE` at their largest encoding
  * New: `SubscribeReq::split_dataver_filters`, `SubscribeReq::MAX_PATH_LEN` and `SubscribeReq::MAX_FIXED_LEN`
  * `DEFAULT_BUFFER_POOL_SIZE`, the default size of `MatterBuffers`, is 9 rather than 10, and `rs-matter-stack` without a `max-im-buffers-*` feature has two IM buffers for each responder and one more (9 by default) rather than 10
* Fix: `TcpNetwork` resets a TCP connection whose peer does not acknowledge the close within `TcpConfig::close_timeout` (2 s by default). Before, a silent peer could keep a slot, or the listener, waiting forever (#676)
  * New: `TcpNetworkSocket::abort`, which resets the stream; the default does nothing
* Fix: when a server answers a read, a subscribe, a write or the next invoke chunk with a `StatusResponse`, the IM client returns its status (e.g. `ResourceExhausted` for a subscription it has no room for), rather than `InvalidOpcode` (#675)
* Fix: an exchange waiting for its peer's answer times out even while other sessions of the node keep being removed. Each removal restarted the timeout, so a subscription report whose `StatusResponse` was lost could hold up all reporting for good (#674)
* Fix: a stack without TCP no longer carries the code that chains TCP with UDP, and `Bump` keeps one copy of its allocation code for all types, which saves 3 to 5 KB of flash on thumbv6m and thumbv7em (#672)
  * New: `NoTcpNetwork`, which `NoTcp` binds to, and the provided methods `NetTcp::chain_send` and `NetTcp::chain_recv` (#672)
* Fix: with a `large-buffers-*` feature, IM reports and BDX blocks over UDP and BTP stay within the UDP packet size; only TCP exchanges send larger messages (#673)
  * Fix: TCP messages stay within the `MAX_TCP_MESSAGE_SIZE` the peer advertised, or 64000 bytes if it advertised none
  * New: `Exchange::max_tx_payload_size`, the largest payload of one message on an exchange
* Fix: a BTP peripheral starts a new session on every handshake request, so that a central can unsubscribe from `C2` and start a new session over the same connection (#670)
* Fix: a bad segment closes a BTP peripheral's session, rather than failing the GATT peripheral and with it the stack (#670)
* Fix: a BTP central skips a data segment that comes before the handshake response, which BlueZ hands over as the last value of an earlier session (#670)
* New: operational Matter-over-TCP transport and stack integration, supporting large-message framing, multiple concurrent peer slots, and client/server connections (#658)
  * Breaking: `BasicInfoConfig::tcp_supported` is removed; the mDNS `T` TXT key and TCP session parameters now follow `Transport::tcp_capability`, which the stack runner sets once the listener is bound
  * Breaking: `large-buffers` now means 64 KB rather than 1 MB, and the new `large-buffers-*` features (`4096`..`1048576`) select other sizes
  * Breaking: the std `TcpNetwork<N>` is replaced by `TcpNetwork` over `TcpNetworkSockets` and `TcpNetworkBuffers`
  * Breaking: `StdNetStack` has a type parameter for TCP, which defaults to `NoTcp`; `StdNetStack::with_tcp(&buffers, &config)` enables operational TCP
* Fix: when `BasicInfoConfig::unique_id` is empty (the default), `rs-matter` serves its own random and persisted ID (#669)
* New: the `Commissioner` reports its steps and can be cancelled through `CommissionHooks`; a cancel rolls the device back by disarming its fail-safe, and returns the new `ErrorCode::Cancelled` (#668)
  * Breaking: `Commissioner::commission`, `commission_over_pase` and `complete_via_case` take an `impl CommissionHooks` (`()` for none)
* Fix: a commissioner keeps its PASE session when the device answers from another address than the one it was dialled at, as the session is found by its ID rather than by the peer address (#668)
  * Breaking: `Exchange::initiate_pase` is replaced by `Exchange::establish_pase`, which always establishes a new PASE session and returns its ID; exchanges over it are opened with `Exchange::initiate_for_session`. `PaseInitiator::perform` returns the session ID as well. `Sessions::get_pase_for_addr` and `Session::is_pase_for_addr` are gone
  * Breaking: `Commissioner::commission` always establishes a new PASE session; the new `Commissioner::commission_over_pase` runs over one the caller established. `CommissionResult::peer_addr` is replaced by `pase_session_id`, which `Commissioner::disarm_fail_safe` and `end_pase` take
* Breaking: `BdxDownloadInitiator::download` takes the largest block to ask the sender for, rather than asking for all the RX buffer holds. If the buffer cannot hold a block that large, it asks for the largest power of two the buffer can hold. An OTA Requestor asks for at most `ota_req::OTA_MAX_BLOCK_SIZE` (1024 bytes) over a transport other than TCP and `ota_req::OTA_MAX_BLOCK_SIZE_TCP` (8192 bytes) over TCP, as the Core spec requires (#665)
* Fix: a plaintext session is removed once its last exchange is gone, rather than staying until evicted and possibly pushing out an established CASE session (#661)
  * Fix: plaintext sessions not removed yet are evicted before any other session
  * Fix: evicting a plaintext or group session sends no `CloseSession`, which the spec allows only within PASE and CASE sessions
  * Fix: the `CloseSession` for a session closed over a dropped exchange that still retransmits is actually sent
* Breaking: `Matter` and the `MatterStack` constructors take a `DevCommData`: the device's passcode (`DevCommData::Passcode`, as before), or the SPAKE2+ verifier it was given at manufacturing (`DevCommData::Verifier`), which the Core spec asks of a device with a static passcode. Such a device prints no pairing code or QR code. `TEST_DEV_COMM` is now a `DevCommData`; `TEST_BASIC_COMM` has the test passcode and discriminator (#659)
  * New: `Spake2P::compute_verifier`, the verifier of a passcode, for manufacturing tools
  * Fix: a commissioning window reports whether it is basic or enhanced from how it was opened, rather than from whether it has a passcode
* Breaking: the errors of `utils::storage::{WriteBuf, ReadBuf}` and `utils::codec::base38` are crate-local types rather than the global `Error`: `BufferError` and `Base38Error`. This is the first step of the per-crate error refactor described in `docs/error-refactor-issue-192.md` (#657)
  * New: `error::Error2<T>`, an error generic over its code type, and `error::MatterError`, the bounds such a code type must satisfy. `Error2` replaces `Error` once every crate is converted
  * New: `error::BufferErrorCode` (`BufferTooSmall`, `UnexpectedEof`) and `error::Base38ErrorCode` (`InvalidCharacter`, `InvalidLength`, `OutputTooSmall`) in place of the 13 `ErrorCode` variants the crate used, so a base38 failure now says which byte was wrong rather than just `InvalidData`
  * `BufferError` converts to `Error`, so `?` into a `Result<_, Error>` still compiles; `Base38Error` does not, as its only caller converts it where it decodes
  * Breaking: `WriteBuf::append_with_buf` is generic over its callback's error type, which it only propagates and never produces
  * Breaking: `WriteBuf::reserve` no longer reports a non-pristine buffer as an error - that is caller misuse, and is now a `debug_assert!`
  * Breaking: running out of room in a `WriteBuf` reports `ErrorCode::BufferTooSmall` instead of `ErrorCode::NoSpace`, except through a `TLVWrite`, which keeps `NoSpace` so that long reads still chunk
* New: `AudioAvStreamHandler`, an audio-only handler of the Camera AV Stream Management cluster for the Audio Doorbell device type (#646)
* Fix: `CameraAvStreamHandler` returns the status codes the spec asks for in `SetStreamPriorities`, and reports `CamAvError::DynamicConstraint` as `DYNAMIC_CONSTRAINT_ERROR` (#646)
* Fix: a persisted subscription is not resumed if the node would now grant it a different max interval (e.g. after an `IdleModeDuration` change), so that its subscriber subscribes anew (#656)
* Fix: a subscription with some unsupported or inaccessible paths is accepted with its valid paths, rather than rejected with `InvalidAction` (#655)
* Fix: a subscription is rejected with `InvalidAction` if its min interval is greater than its max interval, or if its wildcard event paths match no accessible event (#655)
* New: `dm::devices` has a constant for each device type of the Matter 1.6 Device Library (#653)
  * Breaking: `DEV_TYPE_SMART_SPEAKER` is now `DEV_TYPE_SPEAKER`, and `DEV_TYPE_VIDEO_PLAYER` is now `DEV_TYPE_BASIC_VIDEO_PLAYER`, as the Device Library names them
* Fix: `DEV_TYPE_AGGREGATOR`, `DEV_TYPE_BRIDGED_NODE`, `DEV_TYPE_GENERIC_SWITCH`, `DEV_TYPE_SPEAKER`, `DEV_TYPE_CASTING_VIDEO_PLAYER` and `DEV_TYPE_BASIC_VIDEO_PLAYER` report the revision of the Matter 1.6 Device Library, which the certification tests require (#653)
* Breaking: `rs-matter-stack` has one stack type for Ethernet, Wifi and Thread: `MatterStack<'a, B, S, E = ()>`, where `S` is a `StackNetwork`: a networks store (`EthNetwork`, `WifiNetworks`, `ThreadNetworks`, `AnyNetworks`), or a type of a platform crate that pairs a store with the memory of its drivers (`MatterStack::context`), so that `E` stays for user data. `EthStackNetwork`, `WifiStackNetwork`, `ThreadStackNetwork` and `AnyStackNetwork` decide which run methods a stack has, so that e.g. a stack with a Thread store cannot run Wifi. The `Network` trait, `Eth`, `WirelessBle` and the `EthMatterStack`, `WifiMatterStack`, `ThreadMatterStack` and `WirelessMatterStack` aliases are gone; `network()` is `embedding()` (#652)
  * Breaking: the run methods name the network: `run_eth`; `run_thread` and `run_wifi` for concurrent commissioning (formerly `run_coex`), `run_thread_no_coex` and `run_wifi_no_coex` (formerly `run`), `run_thread_oper` and `run_wifi_oper`. The `run_preex` methods are gone: pass a `PreexistingEthernet` or `PreexistingWireless` driver. The root endpoints are `eth_root_endpoint`, `thread_root_endpoint` and `wifi_root_endpoint`
  * New: `MatterStack::run`, `run_no_coex` and `run_oper` with an `AnyDriver`: they run Ethernet, Wifi or Thread, whichever the driver runs, with one data model handler type for all three, so the Interaction Model and the cluster handlers are compiled once. `MatterStack::select_net_type` picks the network from the saved networks; `MatterStack::networks` gives access to the store
  * New: `stack::any::AnyNetDriver`, an `AnyDriver` holding the Ethernet, Wifi or Thread driver the node runs; `eth::NoEthernet` for a node without Ethernet
  * Breaking: the BTP transport is no longer part of `MatterStack`: the run methods that commission over BLE keep it in the bump arena, so their stacks need `wireless::BTP_BUMP_SIZE` more in `B`, and Ethernet-only stacks are about 4.5 KB smaller
  * New: `MatterStack::embedding_mut` and `context_mut`; `Bump::alloc_init` and `alloc_init!`, which build an object in its slot
  * New: `dm::networks::any`: `AnyNetworks`, a networks store for any of the three that remembers its network type, Ethernet included; `AnyNetCtl`; `InactiveDiag`. And `endpoints::any_net_handler`
  * New: `Networks::net_type`
  * New: `networks::wireless::DEFAULT_MAX_NETWORKS` (2), the default size of `WifiNetworks`, `ThreadNetworks` and `AnyNetworks`; `stack::wireless::MAX_WIRELESS_NETWORKS` is gone
  * Breaking: `NetworkType` moved to `rs-matter-node-core` (still re-exported from `net_comm`); `NetworkType::cluster()` is `net_comm::cluster(NetworkType)`
* Fix: a BTP peripheral takes the smaller of its GATT MTU and the MTU in the handshake request, never below the minimum, as the spec asks, instead of the minimum MTU whenever the two differ (#650)
  * Breaking: `Btp::set_relaxed_mtu_nego` is now `Btp::set_strict_mtu_nego`, which brings back the old behavior
* New: `WifiMatterStack::run_oper` and `ThreadMatterStack::run_oper`: run the stack without BLE (#649)
* Fix: removing the last fabric also removes the stored networks, as the spec requires; `CommPolicy::remove_networks_on_last_fabric` can turn this off (#649)
  * Breaking: `NetCommHandler::new` takes the `CommPolicy` too
* New: `CommPolicy::open_comm_window_on_last_fabric`: open a basic commissioning window once the last fabric is removed (#649)
* Fix: a CASE session whose peer stopped acknowledging becomes defunct rather than expired, so the peer can still use it, which revives it (#648)
* New: `Session::state` returns the session's `SessionState`: `Reserved`, `Active`, `Defunct` or `Expired` (#648)
* Fix: an ICD operating as a LIT advertises no session idle interval (`SII`), neither over mDNS nor in its CASE / PASE session parameters, so that its peers do not hold back their retransmissions until it is asleep again (#644)
* Fix: the advertised `SII` is capped to one hour, the spec's maximum (#644)
* Fix: a CASE initiator retransmits to a peer that advertises `ICD=1` at the peer's active interval, ignoring any `SII` it advertises, as it reaches such a peer only while it is active. (#644)
* Fix: `ChainedNetwork` returns the errors of waiting on its networks instead of dropping them (#643)
* Fix: dropping the last mDNS responder wakes those waiting for there being none (#635)
* Fix: a fail-safe expiry wakes the waiters on the PASE sessions it removes (#635)
* Fix: an exchange whose session is gone no longer clears the packet of another exchange from the RX or TX buffer (#635)
* Fix: on Windows, the `async-io` UDP adapter ignores the "connection reset" a receive reports for an earlier send to a closed port (#635)
* Fix: `Btp::send` fails after the connection idle timeout if nothing takes the packet before it, instead of blocking sending for good (#635)
* Fix: `ChainedNetwork` receives from its other network if the packet the first one reported is gone; `NetworkReceive::recv_from` must be cancel-safe (#635)
* New: `BasicInfoConfig::max_subscription_max_interval_secs` (default `DEFAULT_MAX_SUBSCRIPTION_MAX_INTERVAL_SECS`, 120 s): the greatest max interval granted to a (non-ICD) subscription (#642)
* Fix: a non-ICD subscription whose min interval floor is close to its max interval no longer expires before it can report (#642)
* New: on Windows, a Wi-Fi `NetCtl`, `WirelessDiag` and `WifiDiag` over the Native Wifi API: `dm::networks::wifi::win32::Win32WifiCtl`. The `onoff_light_bt` example uses it on Windows (#641)
* New: on Windows, a BLE GATT peripheral and central over its Bluetooth LE API: `transport::network::btp::win32`, and `stack::ble::Win32GattPeripheral`. The `onoff_light_bt` example runs on Windows too (#639)
* Fix: MRP: an ICD sender accounts for its own polling interval in the retransmission backoff (#638)
* New: `rs-matter-stack`, re-exported as `stack`: the assembly of a node over a network driver (#636)
* Breaking: `rs-matter` is split into crates, which it re-exports under the existing paths, so that an edit outside of the generated code no longer re-checks it; the moved and changed APIs are listed in `docs/crate-split-design.md` (#634)
  * Breaking: the handler contexts no longer hand out the `Matter` and the `Exchange`, and the system cluster handlers take a `&Matter` when created
  * Breaking: node types in the cluster handler modules use their own enums instead of the generated ones
  * Breaking: the generated cluster clients work over `im::ImClient`, and most of their methods return `impl Future`
  * Breaking: `im::client` is gone, its contents are in `im`
  * Breaking: the generated cluster code logs through functions in `dm`, so its messages are attributed to `rs-matter-dm-core`
* Breaking: the MSRV is 1.92 (#631)
* New: `utils::futures`, `utils::timers`, `utils::io` and `utils::storage::String`, which re-export what `rs-matter` uses from `embassy-futures`, `embassy-time`, `embedded-io-async` and `heapless` (#631)
  * Breaking: `utils::select` is renamed to `utils::futures`
  * Breaking: `utils::codec::base38::decode_vec` returns a `utils::storage::Vec`
* New: `MultiSignal` and `IfMultiMutex` (with `IfMultiMutexGuard`) are types of their own, which keep a waker per waiter in an intrusive list, so that waiters from different tasks do not wake each other (#630)
* Fix: on Windows, the `async-io` UDP adapter sends to an IPv4 peer through an IPv6 socket in IPv4-mapped form, as Windows does not accept a plain IPv4 address there (#629)
* Fix: placing an mDNS resolve or browse request wakes the responder waiting for it, and an answered resolve wakes the next resolver, so that a resolve does not time out when nothing else wakes the task (#628)
* Fix: a CASE responder that rejects a Sigma1 ends the exchange, instead of waiting for a Sigma3 until it times out (#625)
* New: `CaseInitiator` fails with `ErrorCode::NoSharedTrustRoots` when the responder has no fabric and node ID matching the Sigma1 (#625)
* Fix: fabric indices are handed out in increasing order, wrapping around from 254 to 1, as the spec has it, so that the index of a removed fabric is not reused soon; the next one is persisted under `NEXT_FABRIC_INDEX_KEY` (#624)
* Fix: a CASE resumption record whose fabric is gone leads to a full handshake, instead of a resumed session without a fabric (#624)
* Fix: with feature `send-sync` (formerly `sync-mutex`), the futures of `rs-matter` are `Send`, so they can run on a work-stealing executor (#622)
  * Breaking: `DynBase` is renamed to `MaybeSendSync` and implemented for every type (with `send-sync`, for every `Send + Sync` type), so own impls of it have to be removed
  * Breaking: most public traits extend `MaybeSendSync` (the network traits `MaybeSend`), and their async methods return `MaybeSend` futures; the associated types of `Crypto` and the generic closures the traits take (e.g. in `NetCtl::scan` and the hooks' `run`) are `MaybeSend` too
  * Breaking: `SecureChannel` takes the attribute change notifier as a type parameter (`SecureChannel<C, N, H>`) instead of a `&dyn AttrChangeNotifier`, `PaseResponder<'a, C, N>` borrows the crypto and the notifier, and `PaseInitiator::perform` takes the crypto by reference
  * Breaking: `AttrDetails::cluster_status` and `CmdDetails::cluster_status` are `Mutex<Cell<..>>`; use `cluster_status()` and `set_cluster_status()`
  * Breaking: `UnitTestingHandler` takes its data as a `Mutex<RefCell<..>>`
* New: the blocking `Mutex` implements `Clone`, `Debug` and `defmt::Format` when its contents do (#622)
* Fix: callers that initiate to a node while its CASE session is being established wait for that handshake and use its session, or get its error, instead of each running a handshake of their own (#620)
* New: `MultiSignal` and `IfMultiMutex`, aliases of `Signal` and `IfMutex` that mark the places where waiters from different tasks may wait at the same time (#620)
* Fix: a reply on an unsecured session we initiated (e.g. a `CASESigma2`) is no longer taken for a message of an unsecured session the same peer initiated (e.g. its lingering Check-Ins), as only the latter carry no destination node ID (#619)
* Fix: a Check-In from a device opens an unsecured session on the receiving node, as the spec has it for an unencrypted message with a source node ID, so that a controller's `AsyncScHandler::check_in` gets it instead of the transport dropping it (#619)
* Fix: an ICD counts its active period anew once its operational network is up (an mDNS responder registers), so that a network slow to come back after a wake-up doesn't eat it before the device reports or checks in (#619)
* Fix: the `ICDCounter` attribute and `RegisterClientResponse` give the last Check-In counter value used, as the spec has it, so that the next Check-In is past the counter a client registered with; `CheckInCounter::value` (#619)
* Fix: resolves and ICD Check-Ins wait for an mDNS responder before their timeouts start, so those right after boot don't run out while the node joins its network (#618)
  * Breaking: an mDNS responder registers with `Transport::mdns_responder` and takes the requests through the returned `MdnsResponder`
* New: `transport::network::mdns::MdnsTxt`, an iterator over raw DNS-SD TXT data, for mDNS responders of other crates (#618)
* Fix: a resolve or browse in flight with an mDNS responder that stops (e.g. restarted on a network change) is handed back to the next one, instead of waiting for nobody until it times out (#618)
* Fix: the QR scanner reads camera pictures of small printed codes, dim, grainy or skewed, that `rqrr` alone misses (#617)
  * Breaking: `scan_luma`, `scan_luma_with` and `scan_bitmap` give way to `QrLuma::new(pixels, width).scan()`
* Fix: persisted state that cannot be loaded (e.g. written by another firmware) is logged and replaced with defaults instead of failing the boot; `persist::load_logged` (#616)
* Fix: a failing write no longer stops the node or leaves a factory reset, fabric removal or commissioning half-done; ICD Check-Ins wait until their counter is persisted
  * Breaking: `Persist` and `FabricPersist` log and ignore what they cannot store, remove or load; their `strict` constructors return the errors
  * New: `Persist::load`, decoding the stored value with a closure
* Fix: the last-known UTC time is persisted as the integer it is loaded as
* New: a node can have several network interfaces: one `NetCommHandler` each, owning its networks store (by value or `&mut`) under its own KV key and running its connection manager; `DEV_TYPE_SECONDARY_NETWORK_INTERFACE` (#615)
  * Breaking: `NetCommHandler::new` and the Wi-Fi/Thread root endpoint builders take the networks store; `InteractionModelState` and `InteractionModel` lose it, the network controller and `connect_once` (now `wireless::connect_once`)
  * Breaking: `SharedNetworks`, `NetworksAccess`, `HandlerContext::networks` and the `Eth`/`Wireless` IM aliases are gone; `LifecycleOp` gains `FailSafeCommit` and `FailSafeExpiry`; `HandlerContext` gains `broadcast_lifecycle`
  * New: `EventEmitter::emit_u32_event`, sharing one copy of the events queue code among one-field events
  * Breaking: `Matter::suspend_commissioning` / `resume_commissioning` take the networks store and its key
* New: the stored Wi-Fi/Thread networks record their network type, and networks of another type (e.g. after switching a firmware from Thread to Wi-Fi) are ignored rather than misread (#615)
  * Breaking: `WirelessNetwork` gains `NET_TYPE`
* New: `InterfaceEnabled` is persisted with the Wi-Fi/Thread networks and passed to the new `NetCtl::set_enabled`, which refuses `false` by default; `ConnectNetwork` re-enables the interface, and a disabled interface isn't connected (#615)
* Fix: emit the mandatory `BootReason`, `TimeFailure`, OTA Requestor (`StateTransition`, `DownloadError`, `VersionApplied`), Zone Management and Push AV Stream Transport events; Wi-Fi/Thread `ConnectionStatus` too, and `InteractionModel::emit_shut_down` (#614)
  * Breaking: `OtaState::initiate_update` and `TimeSyncClient` take an `AttrChangeNotifier + EventEmitter`
* Fix: the IM client always sends a write request's `TimedRequest` field, which the spec makes mandatory and CHIP devices require (#613)
* New: Expose `rs_matter_codegen::parse_idl` and its syntax tree `rs_matter_codegen::ast` as a public API, for build scripts / proc-macros generating code of their own from the IDL (#613)
* New: `Transport::browse` lists the operational nodes of every fabric with `MdnsBrowseQuery::Operational { compressed_fabric_id: None }`; `Transport::resolve_operational_addrs` resolves any operational node (#612)
  * Breaking: `browse` reports each node as an `MdnsBrowseMatch`
* New: `Fabric::compute_compressed_fabric_id` is public, to tell which fabric an operational advertisement is of (#612)
* Fix: the Time Synchronization client takes the trusted source's granularity, as CHIP does, instead of always seconds, and ignores a source with no time (#611)
* New: General Diagnostics serves `TotalOperationalHours` and `BootReason`, kept by `Matter` (`persist_operational_hours`, `set_boot_reason`) (#610)
* Fix: a subscription report skipped as empty no longer postpones the subscription's keep-alive (#609)
* New: Ethernet Network Diagnostics serves its optional attributes from an `EthDiag` data source, advertised with `clusters!(eth, eth_diag(…))` / `root_endpoint!(eth, eth_diag(…))` (#607)
  * Breaking: `eth_net_handler`, `eth_sys_handler` and `EthDiagHandler::new` take an `&dyn EthDiag`
* New: Thread and Wi-Fi Network Diagnostics advertise their optional attributes and features with `thread_diag(…)` / `wifi_diag(…)`; `ThreadDiag` and `WifiDiag` gain methods for them, and `ResetCounts` (#607)
* Fix: the operational network controller wrapper dropped the Thread diagnostics `ExtAddress` and `Rloc16` (#607)
* Thread Network Diagnostics MAC/MLE counters read as 0, not unsupported, when the backend has no counters (#607)
* Fix: General Diagnostics reports a Wi-Fi or Ethernet interface's hardware address as its 6-byte MAC, not zero-padded to 8 bytes (#606)
* Fix: the Unix network interfaces report their type (Wi-Fi, Ethernet) on Linux (#606)
  * Breaking: `UnixNetif` gains `netif_type`
* Fix: `Commissioner::commission` leaves the PASE session open on success, for network commissioning over it; `complete_via_case` ends it when done, or `Commissioner::end_pase` (#605)
  * Breaking: `CommissionResult` gains `peer_addr`
* Fix: a peer over BLE (BTP) may take up to 30 s to answer, as over TCP, instead of 5 s (#605)
* Fix: the Avahi mDNS backend resolves all of a peer's addresses, not just one, so IPv6 is preferred over IPv4 (#604)
* Fix: `Commissioner::commission` runs over an already open PASE session to the device instead of dropping it; a device accepts no other while it holds one (#603)
* New: `Transport::browse` lists every commissionable node matching a filter, or every node of a fabric, over mDNS; `Transport::resolve_commissionable_addrs` resolves a commissionable node (#603)
  * Breaking: replaces `Transport::browse_commissionable`
  * Breaking: `Transport::wait_mdns_browse_request` returns an `MdnsBrowseQuery`
* New: `rs_matter::ota`: the OTA image file format (#602)
* New: `cargo xtask ota-image`: create, show, extract and re-header OTA images (#602)
* Fix: the OTA Provider sends the image's own `SoftwareVersionString` (#602)
  * Breaking: `OtaImageMeta` gains `version_str`, loses `size`
* OTA Provider: `OtaImagesRegistry` is told the requesting node, and gets `NotifyUpdateApplied` (#602)
  * Breaking: `query` and `apply` take an `OtaRequestorId`; new `applied` method
* Fix: the built-in mDNS responder no longer re-announces its services every 30 s, which kept waking a sleeping device (#598)
* ICD-aware subscription reporting: an Intermittently Connected Device keeps its subscriptions alive with its own wake-ups, rather than being woken up by them (#590)
  * Breaking: `ImStats` gains `next_keep_alive_at`
  * Breaking: `IcdAdvertisement` gains `idle_mode_duration_s`
* New: `BasicInfoConfig::min_subscription_max_interval_secs` (default `DEFAULT_MIN_SUBSCRIPTION_MAX_INTERVAL_SECS`, 40 s as before): the least max interval granted to a (non-ICD) subscription (#590)
* Fix: the fail-safe and commissioning window expiry checks no longer wake the device every second; they sleep until the earlier of the two deadlines, or until one is armed / opened (#590)
* Evict sessions so that every fabric keeps the CASE sessions it is guaranteed (`CapabilityMinima.CaseSessionsPerFabric`): a full session table evicts a CASE session within its fabric's share only when no other session can be evicted, and group sessions never evict a live CASE session; a startup warning flags `max-sessions-*` too small for 3 CASE sessions per fabric (#597)
* Breaking: the `max-fabrics-1` to `max-fabrics-4` features now take effect (#597)
* Breaking: remove the non-standard Secure Channel status code `SCStatusCodes::SessionNotFound` (5), with all associated processing of it (#596)
* Fix: a failed subscription report no longer removes a session to the subscriber, which could hit a newer, healthy session to the same peer; the transport already expires a session whose peer stopped acknowledging (#594)
* Fix: attribute changes made while a new subscription's priming report is in flight are no longer purged before that subscription reports them (#592)
* Fix: completing a subscription priming report preserves another in-flight report and its cancellation (#591)
* Fix: when the session table is full, a new `CASESigma1` / `PBKDFParamRequest` evicts a session and proceeds, rather than being answered with Busy; Busy is sent only if no session can be evicted (#587)
* Fix: support for peers that use multiple IP addresses for the same UDP session (586)
* More fixes for Sleepy End Devices, now primarily for the initiator (#584)
  * Fix: as CASE / PASE initiator, apply the responder's MRP session parameters (Sigma2, Sigma2_Resume, PBKDFParamResponse) to the new session instead of keeping our own defaults
  * Fix: the session parameters of CASE / PASE handshake messages are now always sent, by initiator and responder alike, and carry the SAI / SII (the SII as over mDNS), the ICD's Active Mode Threshold as SAT, and the data model / interaction model revisions and specification version the spec requires
  * Fix: peer-advertised SAI / SII values above one hour are ignored, like zero ones
  * Fix: MRP paces each (re)transmission by the peer's idle interval (SII) unless we heard from it within its active threshold (SAT)
  * Fix: a peer that does not advertise its SAI / SII / SAT is assumed to use the spec defaults (300 / 500 / 4000 ms), rather than our own configured values or a 5000 ms SII; `default_peer_mrp_params` is removed, and a session set up without a handshake takes its peer's parameters from the new `ReservedSession::set_peer_mrp_params`
  * Fix: an ICD with no configured SII advertises its slow polling interval as its SII, rather than none (which had peers assume 500 ms)
  * New: an ICD advertises its Active Mode Threshold in the `SAT` mDNS TXT key
  * Breaking: `IcdAdvertisement` now describes every ICD (SIT-only too)
  * Breaking: `CaseInitiator::perform` / `PaseInitiator::perform` take an optional `PeerMrpParams` - the peer's mDNS TXT hint - seeding the handshake
* Fix: correctly order C1 and C2 in the BTP GATT handshake to fix comissioning over bluez/bluer (#582)
* Fix: `LitIcdMgmtHandler::CLUSTER` no longer claims the Dynamic SIT/LIT feature, which the device did not implement; `LitIcdMgmtHandler::CLUSTER_DSLS` claims it, backed by the new `LitIcd::set_sit_required` (#580)
* Breaking: the ICD Management cluster is now split into two variants: SIT-only and LIT  (#580)
* Breaking: ICD LIT cluster handler: new, separate slow poll parameter (SII) for when the device operates in SIT mode, different form its (potentially much longer) LIT SII (#580)
* Fix: unresumed persistent sessions that fail to report to their subscribers were retried indefinitely (#580)
* Breaking: simplify the ICD support by running everything and just informing the user about the current ICD state (#579)
* Fix: an unsecured session initiated by the device (e.g. for an ICD Check-In) no longer swallows a peer-initiated `CASESigma1` / `PBKDFParamRequest` from the same address, which made CASE fail right after a Check-In (#579)
* Fix: the transport no longer wakes every 50/100 ms while idle; new `IfMutex::wait_until` (#578)
* Fan Control cluster handler (`FanControlHandler` / `FanControlHooks`) (#577)
* Fix the Mode Select cluster handler to set the current mode into the hooks upon startup (#576)
* Fix the Thread Diagnostics cluster handler to not return "invalid action" when the routes table is reported with chunked reads (#575)
* Breaking: remove `AsyncHandler::read_awaits/write_awaits/invoke_awaits`, as they are no longer used (#574)
* `Matter::kv` now returns a named type - `MatterKvBlobStoreAccess` (#572)
* Breaking: rework the persistence story for level-control, on-off and color-control in that `rs-matter` persists everything (#568)
* Thermostat, Electrical Power Measurement, Electrical Energy Measurement and Power Topology cluster handlers, plus the Thermostat and Electrical Sensor device types (#568)
* Log which event overflowed the event ring buffer, and how big it is (#568)
* Make the `fabrics`, `sessions`, `rtc` and `basic_info_settings` fields in `MatterState` public and deprecate `Matter::with_rtc` (#570)
* New APIs: `Session::is_reserved`, `Session::is_expired`, `Session::expire`, `Sessions::iter_mut`, `Sessions::remove_where`, `Sessions::expire_where` (#570)
* Fix: session removal notification should support multiple waiters (#570)
* Fix, breaking: `Commissioner` contained the `&'a mut NocGenerator<'a>` anti-pattern; fixed by introducing an extra lifetime - `'b` (#567)
* Fix: `Commissioner::commission` should remove any stale sessions (#567)
* Process incoming "Session not found" messages from the peers by removing these sessions on our end (#567)
* Fix: make `tokio` and `tokio-stream` optional, gated behind `bluer` (#564)
* Fix: gate the BlueZ zbus proxies behind target_os = "linux" (#562)
* Fix: never answer with "no session" messages expecting no answer (#560)
* Fix: faster clusters' codegen (#558)
* Fixes for issues uncovered by new unit tests (#557):
  * Mbedtls accepted off-curve points on public-key import;
  * Openssl/mbedtls panicked on CCM decrypt of input shorter than the tag;
  * Derived tlv_iter emitted a struct start for datatype = "list" structs;
  * TLVSequenceTLVIter mis-tracked container nesting (debug panic, missing end token);
  * DirKvBlobStore::load failed on an exact-fit buffer; Dir/File stores now report `ErrorCode::BufferTooSmall`;
  * ArmFailSafe(0) while idle should be a no-op;
  * AddGroup should validate the name before mutating;
  * `acl_add_init` now rejects PASE auth mode;
  * A fresh session's replay window is seeded by the first received message;
* Miri support: fixed an aliasing issue in `PooledBuffers` and a `transmute` flagged by miri; unit tests for covering all unsafe code; miri CI run on those unit tests (#556)
* Fix: narrow size of `cluster_status`.
* Breaking: change to `set_cluster_status` and `cluster_status` on `CmdDetails` and `AttrDetails` and to the status constructors.
* Fix: change argument type of `TryFrom` for `AttributeId` from `CmdId` to `AttrId` (#600).

## [0.4.1] - 2026-09-17
* Fix: `NameSliceIter::next_back` in the builtin mDNS responder always returned `None`, breaking reverse label iteration (#554)
* Fix: BTP ACKs sender was wrongly using the RECV timeout of 15s for sending (#554)
* Fix: the `respond` module now uses ~ 2x less memory (#554)

## [0.4.0] - 2026-09-14
* Fix: A persisted subscription is now resumed under the subscription ID it had before the reboot (#552)
* Commissioning handover: `Matter::suspend_commissioning` and `Matter::resume_commissioning` - the building block for NFC (NTL) commissioning, where phase 1 runs on the NFC subsystem (#550)
* `xtask onboard` - generate a device's manual pairing code, QR code text, NFC NDEF message, the QR code itself, etc. etc. from the commissioning parameters (#550)
* Fix: Certificate serial numbers are now always valid DER INTEGERs: the CA generators encode a drawn `u64` rather than using raw random bytes, and `validate_serial_number` rejects a redundant leading `0xFF` as well as a redundant leading `0x00` (#549)
* (Breaking) Update to all RustCrypto crates as well as `rand_core` to their latest versions (#548)
* (Breaking) Update the non-crypto dependencies to their latest majors: `pinned-init`, `strum`, `num-derive` and a few others (#548)
* (Breaking) Better matching syntax; utils for non-networking system clusters (#547)
* (Breaking) Streamline the factory reset and startup story of all clusters with persistence (#546)
* (Breaking) Retire `GenDiag::reboot_count` and `GenDiag::uptime_ms` as they are now implemented directly in `rs-matter` (#543)
* Add PAF and NTL options to `DiscoveryCapabilities`; `QrPayload::as_ndef` (#543)
* Streamline the logging of the E2E test drivers (#542)
* Commissioning - trying to close a non-open comm window should return an error (#541)
* Commissioning over PASE - fix a spurious SessionNotFound error (#541)
* Support for PICS and the TH tool (#541)
* Mode Select and Mode base clusters (#540)
* API notifying user code on failed subscription reporting (#539)
* Improved handling of RX and TX timeouts (#538)
* Advertise and use **all** of a node's IPv6 addresses rather than just one (#537)
* (Breaking) Phase 2 of commissioning always goes through operational discovery now (#537)

## [0.3.0] - 2026-08-20
* Groupcast **sending** APIs (`groups` feature): `Exchange::initiate_group` and `ImClient::group_invoke_with`; the `onoff_light_switch` example and the `light_tests` switch endpoint now act on *group* binding targets
* (Breaking) `Matter::is_commissioned` renamed to `Matter::has_fabrics` (#525)
* New `Matter::comm_window_state` method useful downstream for figuring out if the commissioning transport should be enabled (#525)
* Network Recovery data-model support - provisional in Matter 1.6 (#523)
* Groupcast cluster handler support (Matter 1.6) - available when the `groups` feature is enabled (#521)
* Fix CASE Sigma2 retransmissions with randomized ECDSA (#520)
* (Breaking) Optional Time Zones support in the Time Sync Cluster Handler, trait `TimeSync` split into `TimeZones`, `NtpClient` and `NtpServer` (#517)
* (Breaking) Handler lifecycle hook - cluster handlers can now participate in the node's persistence lifecycle (#516)
* (Breaking) The code-generated (sync) `ClusterHandler` trait now also carries a defaulted `run` method, mirroring `ClusterAsyncHandler` (#517)
* (Breaking) Supported Matter Spec Version is now 1.6.0 (#510)
* Exchange initiators - use a random exchange ID (#509)
* Support for commissioning over BTP (#507)
* A new - ReportDataHandler - handler for InteractionModel (#506)
* Multicast groups support is now under a `groups` opt-in feature to save flash size (#505)
* CASE session resumption support - under a `case-resumption` Cargo feature (#503)
* Persistent subscriptions now supported (#504)
  * Subscriptions can be persisted and resumed across a reboot (opt-in via a new `persistent-subscriptions` Cargo feature, off by default)
  * New `case-responder-only` Cargo feature (off by default): `Exchange::initiate` never establishes a new CASE session (it only reuses an existing one, else fails), letting the linker drop the CASE initiator and mDNS resolver from a pure accessory that only reports over sessions its peers established
  * Fix: A subscription is no longer pinned to its establishing session which was incorrect
  * Fix: A not-yet-primed subscription with a `MinIntervalFloor` of 0 is now reported immediately instead of never
  * Fix: A failed report no longer advances the subscription's watermark, so the changes/events it was carrying are retried instead of silently dropped
* Secure Channel Handler (#502)
* (Breaking) ICD support: Check-In Protocol, ICD cluster handler, mDNS advertisements (#501)
* Warn on packet retransmission (#500)
  * (Breaking) Rename feature `debug-tlv-payload` to `log-tlv-payload`
* MCSP Protocol Implementation (#499)
* BTP: handle no-preference handshake MTU of 0 (#497)

## [0.2.0] - 2026-06-25
* Initial release
