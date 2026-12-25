#![forbid(unsafe_code)]
#![deny(warnings)]

//! Clean-room reconstruction of Node #115 `orderbook` TWAP activation twins:
//! - `0x5a10870..0x5a10b05` (661 B): perpetual `TwapTracker::add_twap` (`BufferedMutation` = 0x2b8 B)
//! - `0x5a10b10..0x5a10da5` (661 B): spot `TwapTracker::add_twap` (`BufferedMutation` = 0x2c8 B)

use std::hint::black_box;
use std::num::NonZeroU64;

use twap_add_dep::{
    push_perp, push_spot, BufferedMutation, FTwapState, Time, TwapStatus, User,
};

/// 40-byte TWAP specification copied from `AddTwapArgs` into `TwapState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwapSpec {
    pub w0: NonZeroU64,
    pub w: [u64; 4],
}

/// 0x68-byte active TWAP state inserted into the per-user TWAP map.
#[derive(Debug, PartialEq, Eq)]
pub struct TwapState {
    pub user: User,
    pub spec: TwapSpec,
    pub timestamp: u64,
    pub next_time: Time,
    pub executed_sz: u64,
    pub executed_ntl: u64,
    pub n_slices: u64,
}

/// 0x70-byte argument bundle passed by pointer to `TwapTracker::add_twap`.
pub struct AddTwapArgs<'a, const PAD: usize> {
    pub spec: TwapSpec,
    pub meta: &'a Meta,
    pub buffered_mutations: &'a mut Vec<BufferedMutation<PAD>>,
    pub twap_id: u64,
    pub time: Time,
    pub next_time: Time,
    pub user: User,
}

/// Opaque metadata reference forwarded to `TwapState::to_ftwap`.
pub struct Meta {
    pub data: [u64; 4],
}

/// 40-byte schedule-heap entry (`(next_time, user, twap_id)` laid out as `twap_id, next_time, user`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapEntry(pub Time, pub User, pub u64);

pub struct InnerMap {
    pub data: [u64; 6],
}

pub struct OuterMap {
    pub inner: InnerMap,
}

pub struct MapEntry<'a> {
    pub map: &'a mut InnerMap,
    pub extra: [u64; 4],
}

pub struct Heap {
    pub entries: Vec<HeapEntry>,
}

pub struct TwapTracker {
    pub heap: Heap,
    pub users: OuterMap,
}

impl Heap {
    #[inline(never)]
    pub fn push(&mut self, entry: HeapEntry) {
        self.entries.push(entry);
        black_box(&mut self.entries);
    }
}

impl OuterMap {
    #[inline(never)]
    pub fn entry(&mut self, mut user: User) -> MapEntry<'_> {
        black_box(&mut user);
        black_box(&self.inner.data);
        MapEntry {
            map: &mut self.inner,
            extra: [0; 4],
        }
    }
}

impl<'a> MapEntry<'a> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut InnerMap {
        black_box(&self.extra);
        black_box(&self.map.data);
        self.map
    }
}

impl InnerMap {
    #[inline(never)]
    pub fn insert(&mut self, twap_id: u64, state: TwapState) -> Option<TwapState> {
        self.data[0] = twap_id;
        self.data[1] = state.timestamp;
        self.data[2] = state.n_slices;
        self.data[3] = state.executed_sz;
        self.data[4] = state.executed_ntl;
        self.data[5] = state.spec.w0.get();
        black_box((self, twap_id, state));
        None
    }
}

impl TwapState {
    #[inline(never)]
    pub fn to_ftwap(&self, meta: &Meta) -> FTwapState {
        black_box(meta);
        let s = self.user[0] as u64
            ^ self.spec.w0.get()
            ^ self.spec.w[0]
            ^ self.timestamp
            ^ self.executed_sz
            ^ self.executed_ntl
            ^ self.n_slices
            ^ self.next_time.to_unix_millis();
        black_box(s);
        FTwapState {
            coin: String::new(),
            words: [self.timestamp, 0, 0, 0, 0, 0, 0, 0, 0],
            user: self.user,
            flags: [false; 3],
        }
    }
}

impl TwapTracker {
    #[inline(always)]
    fn add_twap_inner<const PAD: usize>(
        &mut self,
        user: User,
        twap_id: u64,
        time: &Time,
        next_time: &Time,
        meta: &Meta,
        buffered_mutations: &mut Vec<BufferedMutation<PAD>>,
        spec: TwapSpec,
    ) {
        let state = TwapState {
            user,
            spec,
            timestamp: time.to_unix_millis(),
            next_time: *next_time,
            executed_sz: 0,
            executed_ntl: 0,
            n_slices: 1,
        };
        buffered_mutations.push(BufferedMutation::TwapStatus {
            user,
            state: state.to_ftwap(meta),
            status: TwapStatus::Activated,
            twap_id,
            time: *time,
        });
        self.heap.push(HeapEntry(*next_time, user, twap_id));
        let _ = self.users.entry(user).or_default().insert(twap_id, state);
    }

    #[inline(never)]
    pub fn add_twap_perp(&mut self, args: AddTwapArgs<'_, 86>) {
        self.add_twap_inner(
            args.user,
            args.twap_id,
            &args.time,
            &args.next_time,
            args.meta,
            args.buffered_mutations,
            args.spec,
        );
    }

    #[inline(never)]
    pub fn add_twap_spot(&mut self, args: AddTwapArgs<'_, 88>) {
        self.add_twap_inner(
            args.user,
            args.twap_id,
            &args.time,
            &args.next_time,
            args.meta,
            args.buffered_mutations,
            args.spec,
        );
    }
}

fn main() {
    let mut v_perp: Vec<BufferedMutation<86>> = Vec::new();
    let mut v_spot: Vec<BufferedMutation<88>> = Vec::new();
    push_perp(&mut v_perp, BufferedMutation::Text(String::new()));
    push_spot(&mut v_spot, BufferedMutation::Text(String::new()));
    let t = Time(chrono::NaiveDateTime::default());
    let meta = Meta { data: [1; 4] };
    let spec = TwapSpec {
        w0: NonZeroU64::new(1).expect("non-zero"),
        w: [0; 4],
    };
    let mut tracker = TwapTracker {
        heap: Heap { entries: Vec::new() },
        users: OuterMap {
            inner: InnerMap { data: [0; 6] },
        },
    };
    tracker.add_twap_perp(AddTwapArgs {
        user: [0; 20],
        twap_id: 1,
        time: t,
        next_time: t,
        meta: &meta,
        buffered_mutations: &mut v_perp,
        spec,
    });
    tracker.add_twap_spot(AddTwapArgs {
        user: [0; 20],
        twap_id: 2,
        time: t,
        next_time: t,
        meta: &meta,
        buffered_mutations: &mut v_spot,
        spec,
    });
    black_box((v_perp, v_spot, tracker));
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{NaiveDate, NaiveTime};
    use std::mem::{offset_of, size_of};

    fn make_time(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32, ms: u32) -> Time {
        let date = NaiveDate::from_ymd_opt(y, m, d).expect("valid date");
        let time = NaiveTime::from_hms_milli_opt(h, min, s, ms).expect("valid time");
        Time(date.and_time(time))
    }

    #[test]
    fn layout_matches_node115_twap_add_abi() {
        assert_eq!(size_of::<FTwapState>(), 0x78);
        assert_eq!(size_of::<TwapStatus>(), 0x18);
        assert_eq!(size_of::<BufferedMutation<86>>(), 0x2b8);
        assert_eq!(size_of::<BufferedMutation<88>>(), 0x2c8);
        assert_eq!(size_of::<TwapState>(), 0x68);
        assert_eq!(offset_of!(TwapState, spec), 0x00);
        assert_eq!(offset_of!(TwapState, timestamp), 0x28);
        assert_eq!(offset_of!(TwapState, executed_sz), 0x30);
        assert_eq!(offset_of!(TwapState, executed_ntl), 0x38);
        assert_eq!(offset_of!(TwapState, n_slices), 0x40);
        assert_eq!(offset_of!(TwapState, next_time), 0x48);
        assert_eq!(offset_of!(TwapState, user), 0x54);
        assert_eq!(offset_of!(AddTwapArgs<'_, 86>, spec), 0x00);
        assert_eq!(offset_of!(AddTwapArgs<'_, 86>, meta), 0x28);
        assert_eq!(offset_of!(AddTwapArgs<'_, 86>, buffered_mutations), 0x30);
        assert_eq!(offset_of!(AddTwapArgs<'_, 86>, twap_id), 0x38);
        assert_eq!(offset_of!(AddTwapArgs<'_, 86>, time), 0x40);
        assert_eq!(offset_of!(AddTwapArgs<'_, 86>, next_time), 0x4c);
        assert_eq!(offset_of!(AddTwapArgs<'_, 86>, user), 0x58);
        assert_eq!(offset_of!(TwapTracker, heap), 0x00);
        assert_eq!(offset_of!(TwapTracker, users), 0x18);
    }

    #[test]
    fn time_to_unix_millis_clamps_pre_epoch_to_zero() {
        let pre_epoch = make_time(1969, 12, 31, 23, 59, 59, 0);
        assert_eq!(pre_epoch.to_unix_millis(), 0);
        let epoch = make_time(1970, 1, 1, 0, 0, 0, 0);
        assert_eq!(epoch.to_unix_millis(), 0);
        let post_epoch = make_time(2025, 1, 1, 0, 0, 1, 234);
        assert_eq!(post_epoch.to_unix_millis(), 1_735_689_601_234);
    }

    #[test]
    fn add_twap_perp_emits_activated_event_heap_and_state() {
        let mut tracker = TwapTracker {
            heap: Heap { entries: Vec::new() },
            users: OuterMap {
                inner: InnerMap { data: [0; 6] },
            },
        };
        let mut muts: Vec<BufferedMutation<86>> = Vec::new();
        let meta = Meta { data: [7, 8, 9, 10] };
        let user = [0x42; 20];
        let time = make_time(2025, 6, 15, 12, 30, 0, 500);
        let next_time = make_time(2025, 6, 15, 12, 31, 0, 500);
        let spec = TwapSpec {
            w0: NonZeroU64::new(42).expect("non-zero"),
            w: [10, 20, 30, 40],
        };
        tracker.add_twap_perp(AddTwapArgs {
            spec,
            meta: &meta,
            buffered_mutations: &mut muts,
            twap_id: 999,
            time,
            next_time,
            user,
        });
        assert_eq!(muts.len(), 1);
        match &muts[0] {
            BufferedMutation::TwapStatus {
                user: u,
                state,
                status,
                twap_id,
                time: ev_time,
            } => {
                assert_eq!(*u, user);
                assert_eq!(*status, TwapStatus::Activated);
                assert_eq!(*twap_id, 999);
                assert_eq!(*ev_time, time);
                assert_eq!(state.words[0], time.to_unix_millis());
            }
            _ => panic!("expected TwapStatus"),
        }
        assert_eq!(tracker.heap.entries, vec![HeapEntry(next_time, user, 999)]);
        assert_eq!(tracker.users.inner.data[0], 999);
        assert_eq!(tracker.users.inner.data[1], time.to_unix_millis());
        assert_eq!(tracker.users.inner.data[2], 1);
        assert_eq!(tracker.users.inner.data[3], 0);
        assert_eq!(tracker.users.inner.data[4], 0);
        assert_eq!(tracker.users.inner.data[5], 42);
    }

    #[test]
    fn add_twap_spot_emits_activated_event_heap_and_state() {
        let mut tracker = TwapTracker {
            heap: Heap { entries: Vec::new() },
            users: OuterMap {
                inner: InnerMap { data: [0; 6] },
            },
        };
        let mut muts: Vec<BufferedMutation<88>> = Vec::new();
        let meta = Meta { data: [1, 2, 3, 4] };
        let user = [0x99; 20];
        let time = make_time(2025, 7, 1, 0, 0, 0, 0);
        let next_time = make_time(2025, 7, 1, 0, 0, 30, 0);
        let spec = TwapSpec {
            w0: NonZeroU64::new(77).expect("non-zero"),
            w: [1, 2, 3, 4],
        };
        tracker.add_twap_spot(AddTwapArgs {
            spec,
            meta: &meta,
            buffered_mutations: &mut muts,
            twap_id: 1234,
            time,
            next_time,
            user,
        });
        assert_eq!(muts.len(), 1);
        assert!(matches!(
            &muts[0],
            BufferedMutation::TwapStatus {
                status: TwapStatus::Activated,
                twap_id: 1234,
                ..
            }
        ));
        assert_eq!(tracker.heap.entries, vec![HeapEntry(next_time, user, 1234)]);
        assert_eq!(tracker.users.inner.data[0], 1234);
        assert_eq!(tracker.users.inner.data[2], 1);
    }
}
