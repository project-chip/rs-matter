/*
 *
 *    Copyright (c) 2023-2026 Project CHIP Authors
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

#[cfg(feature = "groups")]
use crate::utils::storage::Vec;

/// How many counters before the maximum one the state keeps track of
/// (`MSG_COUNTER_WINDOW_SIZE` in the spec)
const MSG_RX_STATE_BITMAP_LEN: u32 = 32;

#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RxCtrState {
    max_ctr: u32,
    ctr_bitmap: u32,
    /// Whether `max_ctr` reflects a counter actually received from the peer.
    /// Until then, the first message received seeds the state.
    synced: bool,
}

impl RxCtrState {
    /// Create a state synchronized to `max_ctr`, with every earlier counter treated as seen.
    #[cfg(any(feature = "groups", test))]
    pub const fn new(max_ctr: u32) -> Self {
        Self {
            max_ctr,
            ctr_bitmap: u32::MAX,
            synced: true,
        }
    }

    /// Create a state for a peer whose counter is not known yet: the first message
    /// received is accepted and synchronizes the state to its counter (see `post_recv`).
    pub const fn new_unsynced() -> Self {
        Self {
            max_ctr: 0,
            ctr_bitmap: u32::MAX,
            synced: false,
        }
    }

    fn contains(&self, bit_number: u32) -> bool {
        (self.ctr_bitmap & (1 << bit_number)) != 0
    }

    fn insert(&mut self, bit_number: u32) {
        self.ctr_bitmap |= 1 << bit_number;
    }

    /// The bitmap when `max_ctr` jumps to a counter with no known history before it: the
    /// first message from the peer, or a jump past the window.
    ///
    /// Unicast: no earlier counter counts as seen, as with CHIP and matter.js. A message
    /// can arrive after one sent after it - reordered by the network, or retransmitted
    /// after it was lost - and would otherwise be dropped as a duplicate every time. This
    /// lets no replay through: those counters were never received, and the keys of a new
    /// secure session are new.
    ///
    /// Group (counters with rollover): every earlier counter counts as seen, as the spec
    /// says.
    const fn bitmap_after_reset(with_rollover: bool) -> u32 {
        if with_rollover {
            u32::MAX
        } else {
            0
        }
    }

    /// Receive a message and update RX state accordingly.
    ///
    /// The method will return `false` if the message is detected to be duplicate, and therefore,
    /// the RX state had not been updated.
    ///
    /// `with_rollover` selects how "forward" vs "behind" is computed:
    /// - `false` (unicast): plain numeric comparison —
    ///   the counter is monotonic and does not roll over within a session.
    /// - `true` (group): modular comparison — a counter is forward
    ///   iff `(msg_ctr - max_ctr) mod 2^32` falls in `[1, 2^31 - 1]`, otherwise behind.
    pub fn post_recv(&mut self, msg_ctr: u32, is_encrypted: bool, with_rollover: bool) -> bool {
        if !self.synced {
            // First message from the peer: synchronize to its counter
            self.max_ctr = msg_ctr;
            self.ctr_bitmap = Self::bitmap_after_reset(with_rollover);
            self.synced = true;

            return true;
        }

        if msg_ctr == self.max_ctr {
            // Duplicate
            return false;
        }

        let (is_forward, udiff) = if with_rollover {
            let fwd = msg_ctr.wrapping_sub(self.max_ctr);
            if fwd <= i32::MAX as u32 {
                (true, fwd)
            } else {
                (false, self.max_ctr.wrapping_sub(msg_ctr))
            }
        } else {
            (msg_ctr > self.max_ctr, msg_ctr.abs_diff(self.max_ctr))
        };

        if !is_forward && udiff <= MSG_RX_STATE_BITMAP_LEN {
            // In Rx Bitmap
            let index = udiff - 1;
            if self.contains(index) {
                // Duplicate
                false
            } else {
                self.insert(index);
                true
            }
        }
        // Now the leftover cases are the new counter is outside of the bitmap as well as max_ctr
        // in either direction. Encrypted only allows in forward direction
        else if is_forward {
            self.max_ctr = msg_ctr;
            if udiff <= MSG_RX_STATE_BITMAP_LEN {
                // The previous max_ctr is now the actual counter. A shift by the
                // whole window leaves no earlier counter in it.
                self.ctr_bitmap = self.ctr_bitmap.checked_shl(udiff).unwrap_or(0);
                self.insert(udiff - 1);
            } else {
                self.ctr_bitmap = Self::bitmap_after_reset(with_rollover);
            }
            true
        } else if !is_encrypted {
            // This is the case where the peer possibly rebooted and chose a different
            // random counter
            self.max_ctr = msg_ctr;
            self.ctr_bitmap = Self::bitmap_after_reset(with_rollover);
            true
        } else {
            false
        }
    }
}

/// Max number of unique group message senders tracked for replay protection.
#[cfg(feature = "groups")]
pub const MAX_GROUP_CTR_ENTRIES: usize = 16;

/// A per-(fabric_idx, source_node_id) message counter entry for group messages.
#[cfg(feature = "groups")]
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct GroupCtrEntry {
    fab_idx: u8,
    src_nodeid: u64,
    rx_ctr: RxCtrState,
    /// Monotonic "clock" for LRU eviction (higher = more recently used).
    last_used: u32,
}

/// Fixed-size store for group message counters that persists across ephemeral
/// group session lifetimes, preventing replay attacks.
///
/// When the store is full, the least-recently-used entry is evicted.
#[cfg(feature = "groups")]
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct GroupCtrStore {
    entries: Vec<GroupCtrEntry, MAX_GROUP_CTR_ENTRIES>,
    clock: u32,
}

#[cfg(feature = "groups")]
impl GroupCtrStore {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            clock: 0,
        }
    }

    /// Validate and record a group message counter.
    ///
    /// Returns `true` if the message is new (not a duplicate), `false` if duplicate.
    /// On first message from a new (fab_idx, src_nodeid), trust-first: accept and create entry.
    pub fn post_recv(&mut self, fab_idx: u8, src_nodeid: u64, msg_ctr: u32) -> bool {
        self.clock = self.clock.wrapping_add(1);

        // Look for existing entry
        for entry in &mut self.entries {
            if entry.fab_idx == fab_idx && entry.src_nodeid == src_nodeid {
                entry.last_used = self.clock;
                // Group messages are always encrypted and use a rollover counter
                return entry.rx_ctr.post_recv(msg_ctr, true, true);
            }
        }

        // New sender — trust-first: accept and create entry
        let new_entry = GroupCtrEntry {
            fab_idx,
            src_nodeid,
            rx_ctr: RxCtrState::new(msg_ctr),
            last_used: self.clock,
        };

        if self.entries.len() < MAX_GROUP_CTR_ENTRIES {
            // Safe: we checked len < capacity
            unwrap!(self.entries.push(new_entry));
        } else {
            // Evict LRU entry
            let lru_idx = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(i, _)| i)
                .unwrap(); // entries is non-empty since len == MAX
            self.entries[lru_idx] = new_entry;
        }

        true
    }
}

#[cfg(feature = "groups")]
impl Default for GroupCtrStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::RxCtrState;

    const ENCRYPTED: bool = true;
    const NOT_ENCRYPTED: bool = false;

    fn assert_ndup(b: bool) {
        assert!(b);
    }

    fn assert_dup(b: bool) {
        assert!(!b);
    }

    /// A state without knowledge of the peer's counter accepts whatever comes
    /// first, however small, and is synchronized to it from then on.
    #[test]
    fn unsynced_accepts_any_first_counter() {
        for first in [0, 1, 16, 17, 101, u32::MAX] {
            let mut s = RxCtrState::new_unsynced();

            assert_ndup(s.post_recv(first, ENCRYPTED, false));
            assert_eq!(s.max_ctr, first);
            assert!(s.synced);

            // Synchronized: the same counter is a duplicate, and an earlier one in the
            // window is new - once
            assert_dup(s.post_recv(first, ENCRYPTED, false));
            if first > 0 {
                assert_ndup(s.post_recv(first - 1, ENCRYPTED, false));
                assert_dup(s.post_recv(first - 1, ENCRYPTED, false));
            }
            if first < u32::MAX {
                assert_ndup(s.post_recv(first + 1, ENCRYPTED, false));
            }
        }

        // An unencrypted first message synchronizes the same way
        let mut s = RxCtrState::new_unsynced();
        assert_ndup(s.post_recv(0, NOT_ENCRYPTED, false));
        assert_dup(s.post_recv(0, NOT_ENCRYPTED, false));
        assert_ndup(s.post_recv(1, NOT_ENCRYPTED, false));
    }

    /// A message which overtook an earlier one from the same peer synchronizes the
    /// state, but the earlier one is still new when it arrives - once.
    #[test]
    fn unsynced_accepts_overtaken_counter() {
        const W: u32 = super::MSG_RX_STATE_BITMAP_LEN;

        for encrypted in [ENCRYPTED, NOT_ENCRYPTED] {
            let mut s = RxCtrState::new_unsynced();

            // A standalone ack (101) overtakes the reply sent before it (100)
            assert_ndup(s.post_recv(101, encrypted, false));
            assert_ndup(s.post_recv(100, encrypted, false));
            assert_dup(s.post_recv(100, encrypted, false));
            assert_dup(s.post_recv(101, encrypted, false));

            // Up to the edge of the window
            assert_ndup(s.post_recv(101 - W, encrypted, false));
            assert_dup(s.post_recv(101 - W, encrypted, false));
        }

        // Behind the window: a duplicate if encrypted, a rebooted peer if not
        let mut s = RxCtrState::new_unsynced();
        assert_ndup(s.post_recv(101, ENCRYPTED, false));
        assert_dup(s.post_recv(100 - W, ENCRYPTED, false));

        let mut s = RxCtrState::new_unsynced();
        assert_ndup(s.post_recv(101, NOT_ENCRYPTED, false));
        assert_ndup(s.post_recv(100 - W, NOT_ENCRYPTED, false));
    }

    /// When a counter jumps past the window - forward, or back as from a rebooted peer -
    /// the counters in the new window are new.
    /// After a jump of exactly the window size, the previous maximum is the oldest
    /// counter in the window, and is still seen.
    #[test]
    fn jump_by_window_size_keeps_previous_max() {
        const W: u32 = super::MSG_RX_STATE_BITMAP_LEN;

        for (is_encrypted, with_rollover) in [
            (ENCRYPTED, false),
            (ENCRYPTED, true),
            (NOT_ENCRYPTED, false),
        ] {
            let mut s = RxCtrState::new_unsynced();
            assert_ndup(s.post_recv(100, is_encrypted, with_rollover));
            assert_ndup(s.post_recv(100 + W, is_encrypted, with_rollover));
            assert_dup(s.post_recv(100, is_encrypted, with_rollover));

            // The counters between them were not received
            assert_ndup(s.post_recv(101, is_encrypted, with_rollover));
        }
    }

    #[test]
    fn jump_clears_window() {
        for encrypted in [ENCRYPTED, NOT_ENCRYPTED] {
            let mut s = RxCtrState::new(100);
            assert_ndup(s.post_recv(200, encrypted, false));
            assert_ndup(s.post_recv(199, encrypted, false));
            assert_dup(s.post_recv(199, encrypted, false));
        }

        // Back past the window: a rebooted peer
        let mut s = RxCtrState::new(100);
        assert_ndup(s.post_recv(10, NOT_ENCRYPTED, false));
        assert_ndup(s.post_recv(9, NOT_ENCRYPTED, false));
        assert_dup(s.post_recv(9, NOT_ENCRYPTED, false));
    }

    #[test]
    fn new_msg_ctr() {
        let mut s = RxCtrState::new(101);

        assert_ndup(s.post_recv(103, ENCRYPTED, false));
        assert_ndup(s.post_recv(104, ENCRYPTED, false));
        assert_ndup(s.post_recv(106, ENCRYPTED, false));
        assert_eq!(s.max_ctr, 106);
        assert_eq!(s.ctr_bitmap, 0xffff_fff6);

        assert_ndup(s.post_recv(118, NOT_ENCRYPTED, false));
        assert_eq!(s.ctr_bitmap, 0xffff_6800);
        assert_ndup(s.post_recv(119, NOT_ENCRYPTED, false));
        assert_ndup(s.post_recv(121, NOT_ENCRYPTED, false));
        assert_eq!(s.ctr_bitmap, 0xfffb_4006);
    }

    #[test]
    fn dup_max_ctr() {
        let mut s = RxCtrState::new(101);

        assert_ndup(s.post_recv(103, ENCRYPTED, false));
        assert_dup(s.post_recv(103, ENCRYPTED, false));
        assert_dup(s.post_recv(103, NOT_ENCRYPTED, false));

        assert_eq!(s.max_ctr, 103);
        assert_eq!(s.ctr_bitmap, 0xffff_fffe);
    }

    #[test]
    fn dup_in_rx_bitmap() {
        let mut ctr = 101;
        let mut s = RxCtrState::new(101);
        for _ in 1..16 {
            ctr += 2;
            assert_ndup(s.post_recv(ctr, ENCRYPTED, false));
        }
        assert_ndup(s.post_recv(132, ENCRYPTED, false));
        assert_ndup(s.post_recv(133, ENCRYPTED, false));
        assert_eq!(s.max_ctr, 133);
        assert_eq!(s.ctr_bitmap, 0xaaaa_aaab);

        // duplicate on the left corner
        assert_dup(s.post_recv(101, ENCRYPTED, false));
        assert_dup(s.post_recv(101, NOT_ENCRYPTED, false));

        // duplicate on the right corner
        assert_dup(s.post_recv(132, ENCRYPTED, false));
        assert_dup(s.post_recv(132, NOT_ENCRYPTED, false));

        // valid insert
        assert_ndup(s.post_recv(102, ENCRYPTED, false));
        assert_dup(s.post_recv(102, ENCRYPTED, false));
        assert_eq!(s.ctr_bitmap, 0xeaaa_aaab);
    }

    #[test]
    fn valid_corners_in_rx_bitmap() {
        let mut ctr = 102;
        let mut s = RxCtrState::new(101);
        for _ in 1..17 {
            ctr += 2;
            assert_ndup(s.post_recv(ctr, ENCRYPTED, false));
        }
        assert_eq!(s.max_ctr, 134);
        assert_eq!(s.ctr_bitmap, 0x2aaa_aaaa);

        // valid insert on the left corner
        assert_ndup(s.post_recv(102, ENCRYPTED, false));
        assert_eq!(s.ctr_bitmap, 0xaaaa_aaaa);

        // valid insert on the right corner
        assert_ndup(s.post_recv(133, ENCRYPTED, false));
        assert_eq!(s.ctr_bitmap, 0xaaaa_aaab);
    }

    #[test]
    fn no_panic_on_large_diff() {
        // Regression: previously `(msg_ctr as i32) - (max as i32)` overflowed in
        // debug when one side was around `i32::MIN as u32`.
        let mut s = RxCtrState::new(1);
        assert_ndup(s.post_recv(0x8000_0000, ENCRYPTED, false));

        let mut s = RxCtrState::new(0x8000_0000);
        assert_dup(s.post_recv(1, ENCRYPTED, false));
    }

    #[test]
    fn encrypted_wraparound() {
        let mut s = RxCtrState::new(65534);

        assert_ndup(s.post_recv(65535, ENCRYPTED, false));
        assert_ndup(s.post_recv(65536, ENCRYPTED, false));
        assert_dup(s.post_recv(0, ENCRYPTED, false));
    }

    #[test]
    fn unencrypted_wraparound() {
        let mut s = RxCtrState::new(65534);

        assert_ndup(s.post_recv(65536, NOT_ENCRYPTED, false));
        assert_ndup(s.post_recv(0, NOT_ENCRYPTED, false));
    }

    #[test]
    fn unencrypted_device_reboot() {
        info!("Sub 65532 is {:?}", 1_u16.overflowing_sub(65532));
        info!("Sub 65535 is {:?}", 1_u16.overflowing_sub(65535));
        info!("Sub 11-13 is {:?}", 11_u32.wrapping_sub(13_u32) as i32);
        info!("Sub regular is {:?}", 2000_u16.overflowing_sub(1998));
        let mut s = RxCtrState::new(20010);

        assert_ndup(s.post_recv(20011, NOT_ENCRYPTED, false));
        assert_ndup(s.post_recv(0, NOT_ENCRYPTED, false));
    }

    #[cfg(feature = "groups")]
    mod group_ctr {
        use super::super::GroupCtrStore;

        #[test]
        fn trust_first_accepts_new_sender() {
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, 100));
        }

        #[test]
        fn rejects_duplicate_counter() {
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, 100));
            assert!(!store.post_recv(1, 0x1111, 100));
        }

        #[test]
        fn accepts_incrementing_counters() {
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, 100));
            assert!(store.post_recv(1, 0x1111, 101));
            assert!(store.post_recv(1, 0x1111, 102));
        }

        #[test]
        fn separate_tracking_per_sender() {
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, 100));
            assert!(store.post_recv(1, 0x2222, 100)); // different src_nodeid
            assert!(store.post_recv(2, 0x1111, 100)); // different fab_idx
        }

        #[test]
        fn rollover_accepts_counter_past_u32_max() {
            // Spec: forward iff (msg - max) mod 2^32 in [1, 2^31 - 1].
            // max near u32::MAX, msg just past zero is still forward.
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, u32::MAX - 1));
            assert!(store.post_recv(1, 0x1111, u32::MAX));
            assert!(store.post_recv(1, 0x1111, 0)); // rolls over
            assert!(store.post_recv(1, 0x1111, 5));
            assert!(!store.post_recv(1, 0x1111, 5)); // duplicate after rollover
        }

        #[test]
        fn rollover_rejects_behind_window_as_replay() {
            // After advancing past rollover, a counter that is "behind" in the
            // modular sense (e.g. the previous max) is a replay → reject.
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, u32::MAX - 10));
            assert!(store.post_recv(1, 0x1111, 100)); // forward by 111 across rollover
                                                      // u32::MAX - 10 is now behind by 111 (mod 2^32), outside bitmap → duplicate.
            assert!(!store.post_recv(1, 0x1111, u32::MAX - 10));
        }

        #[test]
        fn rollover_bitmap_window_across_boundary() {
            // Bitmap should still catch duplicates when the window straddles
            // the u32 rollover boundary.
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, u32::MAX - 5));
            assert!(store.post_recv(1, 0x1111, 2)); // max is now 2; old max is 8 behind (within bitmap)
                                                    // Counter u32::MAX - 5 is within the new bitmap (8 behind, mod 2^32) and seen → duplicate.
            assert!(!store.post_recv(1, 0x1111, u32::MAX - 5));
            // A neighbouring counter within window that was NOT seen → accepted.
            assert!(store.post_recv(1, 0x1111, u32::MAX - 4));
        }

        #[test]
        fn rollover_antipode_is_behind() {
            // Spec puts max + 2^31 exactly into the "behind" half-space.
            let mut store = GroupCtrStore::new();
            assert!(store.post_recv(1, 0x1111, 100));
            // 100 + 0x8000_0000 is at the antipode → behind by 2^31, far outside
            // the bitmap → duplicate.
            assert!(!store.post_recv(1, 0x1111, 100u32.wrapping_add(0x8000_0000)));
        }

        #[test]
        fn evicts_lru_when_full() {
            let mut store = GroupCtrStore::new();
            // Fill up all slots
            for i in 0..super::super::MAX_GROUP_CTR_ENTRIES {
                assert!(store.post_recv(1, i as u64, 100));
            }
            // One more should evict the LRU (slot 0 = src_nodeid 0)
            assert!(store.post_recv(1, 0xFFFF, 200));
            // The evicted sender is now unknown — trust-first accepts it again
            assert!(store.post_recv(1, 0, 100));
        }
    }
}
