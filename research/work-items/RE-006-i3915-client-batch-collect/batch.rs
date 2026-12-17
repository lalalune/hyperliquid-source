//! RE-006. Compare only the five Vec collection and fold specializations.
//! Field projections follow the pinned cancel-by-client-ID batch routes.
use std::hint::black_box;

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
// Layout and conversion from RE-006-node115-whole-orderbook-proof/convert.rs.
#[derive(Clone)]
#[repr(C)]
pub struct Request {
    cloid: [u8; 16],
    asset: u32,
}
pub enum Id {
    Numeric(u64),
    Client([u8; 16]),
}
#[repr(C)]
pub struct Cancel {
    asset: u32,
    id: Id,
}
#[repr(C)]
pub struct Batch {
    entries: Vec<Request>,
    mode: u8,
}
#[repr(C)]
pub struct State<const A: usize, const B: usize> {
    head: [u8; 96],
    time: [u32; 3],
    skip: [u8; A],
    count: usize,
    rest: [u8; B],
    last: [u32; 3],
}
#[repr(u16)]
// Only sizes, alignment, tags and possible unwinding drop are modeled.
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Text(String) = 1,
    Arbitrary(Box<dyn std::any::Any + Send>) = 3,
    TooMany([std::mem::MaybeUninit<u64>; 2], usize) = 0x158,
    Last = 0x1a1,
}
type Reply = Result<Vec<Outcome>, L1Err>;
#[cfg(not(test))]
extern "C" {
    fn expanded_a(user: &[u8; 20]) -> bool;
    fn expanded_b(user: &[u8; 20]) -> bool;
}
type User = [u8; 20];

// Exercise each side of the short-circuit with synthetic test predicates.
#[cfg(test)]
unsafe fn expanded_a(user: &User) -> bool {
    user[0] == 1
}
#[cfg(test)]
unsafe fn expanded_b(user: &User) -> bool {
    user[0] == 2
}

#[inline(always)]
fn convert(it: std::vec::IntoIter<Request>) -> Vec<Cancel> {
    it.map(|r| Cancel {
        asset: r.asset,
        id: Id::Client(r.cloid),
    })
    .collect()
}

type Outcome = Option<L1Err>;
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Origin {
    Action(u8) = 0,
    Client = 3,
}
#[inline(never)]
// Opaque per-item cancellation boundary. No implementation credit.
fn item<const A: usize, const B: usize>(
    state: &mut State<A, B>,
    tag: Origin,
    params: &(&User, &u32, &Id, &u8),
) -> Result<(), L1Err> {
    black_box((state, tag, params, A));
    #[cfg(test)]
    if *params.1 == 7 {
        return Err(L1Err::Last);
    }
    if black_box(false) {
        panic!()
    }
    black_box(Ok(()))
}
macro_rules! batch {
    ($name:ident,$ctr:expr,$last:expr) => {
        #[no_mangle]
        pub fn $name(
            state: &mut State<{ $ctr - 108 }, { $last - $ctr - 8 }>,
            user: &User,
            batch: Batch,
        ) -> Reply {
            let entries = batch.entries;
            let len = entries.len();
            if len > 10000 {
                drop(entries);
                return Err(L1Err::TooMany([std::mem::MaybeUninit::uninit(); 2], len));
            }
            let items: Vec<_> = convert(entries.into_iter());
            let mode = batch.mode;
            let tag = Origin::Client;
            state.count = state.count.saturating_add(items.len());
            // SAFETY: the two predicate boundaries take a live shared 20-byte identity.
            if unsafe { expanded_a(user) || expanded_b(user) } {
                state.last = state.time;
            }
            Reply::Ok(
                items
                    .into_iter()
                    .map(|Cancel { asset, id }| {
                        let res = item(state, tag, &(user, &asset, &id, &mode));
                        match res {
                            Ok(()) => None,
                            Err(e) => Some(e),
                        }
                    })
                    .collect(),
            )
        }
    };
}
mod big {
    use super::*;
    batch!(large, 0x16c0, 0x4df8);
}
mod little {
    use super::*;
    batch!(small, 0xb50, 0x4288);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn request(asset: u32) -> Request {
        Request {
            asset,
            cloid: std::array::from_fn(|i| i as u8),
        }
    }
    #[test]
    fn conversion_layout_and_payload() {
        assert_eq!(size_of::<Request>(), 20);
        assert_eq!(offset_of!(Request, asset), 16);
        assert_eq!(size_of::<Cancel>(), 32);
        assert_eq!(offset_of!(Cancel, id), 8);
        assert_eq!(size_of::<Outcome>(), 112);
        assert_eq!(std::mem::align_of::<Outcome>(), 16);
        let requests = vec![request(0), request(u32::MAX)];
        let output = convert(requests.clone().into_iter());
        assert_eq!(output.len(), 2);
        for (src, dst) in requests.iter().zip(output) {
            assert_eq!(dst.asset, src.asset);
            assert!(matches!(dst.id,Id::Client(bytes) if bytes==src.cloid));
        }
    }

    macro_rules! cases {
        ($entry:path, $count:expr, $last:expr) => {{
            type S = State<{ $count - 108 }, { $last - $count - 8 }>;
            assert_eq!(offset_of!(S, count), $count);
            assert_eq!(offset_of!(S, last), $last);
            let mut s = S {
                head: [0; 96],
                time: [1, 2, 3],
                skip: [0; $count - 108],
                count: usize::MAX - 1,
                rest: [0; $last - $count - 8],
                last: [0; 3],
            };
            let batch = |entries| Batch { entries, mode: 0 };
            let mut ids = Vec::with_capacity(10004);
            ids.resize(10001, request(1));
            assert!(matches!(
                $entry(&mut s, &[1; 20], batch(ids)),
                Err(L1Err::TooMany(_, 10001))
            ));
            assert_eq!(s.count, usize::MAX - 1);
            assert_eq!(s.last, [0; 3]);
            let rows = $entry(&mut s, &[0; 20], batch(vec![request(1); 10000]))
                .ok()
                .unwrap();
            assert_eq!(rows.len(), 10000);
            assert_eq!(s.count, usize::MAX);
            assert_eq!(s.last, [0; 3]);
            for key in [1, 2] {
                s.last = [0; 3];
                let results = $entry(&mut s, &[key; 20], batch(vec![request(7), request(8)]))
                    .ok()
                    .unwrap();
                assert!(matches!(&results[..], [Some(L1Err::Last), None]));
                assert_eq!(s.last, s.time);
            }
            assert!($entry(&mut s, &[0; 20], batch(vec![]))
                .ok()
                .unwrap()
                .is_empty());
        }};
    }
    #[test]
    fn length_guard_counter_and_result_order() {
        cases!(big::large, 0x16c0, 0x4df8);
        cases!(little::small, 0xb50, 0x4288);
    }
}
