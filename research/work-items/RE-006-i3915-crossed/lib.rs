//! RE-006 #3915. The upper pair of crossed-book formatters on node #115.
//! MIT. Preserves the formatter ABI and scan from RE-006-i3915-crossed-book-format.
//! L1Map collection follows RE-001-node115-base-l1map-from-iter/probe.rs.
//! Field tags distinguish opaque formatting callbacks. Their debug output is
//! illustrative, as are the inner slot values and the unused formatter tail.

use std::fmt::{self, Debug, Formatter};

#[repr(transparent)]
pub struct Field<const N: usize, const KIND: u8, const ROLE: u8 = 0>([u64; N]);
impl<const N: usize, const K: u8, const R: u8> Debug for Field<N, K, R> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("field")
            .field(&K)
            .field(&R)
            .field(&self.0)
            .finish()
    }
}

#[repr(transparent)]
struct Half<const V: u8>([u64; 4]);

impl<const V: u8> Debug for Half<V> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("half").field(&V).field(&self.0).finish()
    }
}

#[repr(transparent)]
pub struct SideMap<const V: u8>([Half<V>; 2]);

macro_rules! sides {
    ($pair:expr) => {
        format_args!("SideMap(Bid => {:?}, Ask => {:?})", $pair.0[0], $pair.0[1])
    };
}

impl<const V: u8> Debug for SideMap<V> {
    #[inline(always)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_fmt(sides!(self))
    }
}

#[repr(C)]
pub struct Book<const V: u8> {
    oid: Field<7, 1>,
    cloid: Field<9, 2>,
    slots: Vec<Slot<V>>,
    occupied: usize,
    reserved: u64,
    halfs: SideMap<V>,
    users: Field<4, V>,
    price: Field<1, V, 1>,
    asset: Field<1, V>,
    size: Field<1, V, 2>,
}
#[repr(C)]
pub struct Scan<'a, const V: u8> {
    iter: std::slice::Iter<'a, Slot<V>>,
    index: usize,
    occupied: usize,
}
#[derive(Debug)]
#[repr(transparent)]
pub struct Slot<const V: u8>([u64; 34]);

use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted_vec(vec)
    }
}

type Entries<'a, const V: u8> = L1Map<usize, &'a Slot<V>>;
#[repr(transparent)]
// Keep the temporary at the same size as the hybrid collection. The branch
// hint concerns code placement only. No profile of the original program is known.
struct Orders<'a, const V: u8>(std::mem::ManuallyDrop<Entries<'a, V>>);
impl<'a, const V: u8> Orders<'a, V> {
    #[inline(always)]
    fn collect(scan: Scan<'a, V>) -> Self {
        Self(std::mem::ManuallyDrop::new(Entries::<V>::from_iter(scan)))
    }
}
impl<const V: u8> Drop for Orders<'_, V> {
    #[inline]
    fn drop(&mut self) {
        let storage = &mut self.0;
        // SAFETY: Orders::collect initializes the private storage exactly once.
        // Only this destructor may move or destroy the payload. No code uses the
        // storage after dropping the active variant, including on unwinding.
        // The entries borrow slots and own only the collection itself.
        unsafe {
            match &mut **storage {
                L1Map::Large(v) => {
                    std::hint::cold_path();
                    std::ptr::drop_in_place(v)
                }
                L1Map::Small(v) => std::ptr::drop_in_place(v),
            }
        }
    }
}

impl<const V: u8> Debug for Orders<'_, V> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.0 {
            L1Map::Small(items) => f.debug_map().entries(items.iter().copied()).finish(),
            L1Map::Large(tree) => tree.fmt(f),
        }
    }
}
impl<'a, const V: u8> Iterator for Scan<'a, V> {
    type Item = (usize, &'a Slot<V>);
    fn next(&mut self) -> Option<Self::Item> {
        for slot in self.iter.by_ref() {
            let i = self.index;
            self.index += 1;
            if slot.0[0] as u32 != 2 {
                self.occupied = self.occupied.saturating_sub(1);
                return Some((i, slot));
            }
        }
        None
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.occupied, Some(self.iter.len()))
    }
}
#[repr(C)]
pub struct Output<'a> {
    sink: &'a mut dyn fmt::Write,
    options: u64,
}
#[inline(always)]
fn diagnostic<const V: u8>(b: &&Book<V>, f: &mut Output<'_>) -> fmt::Result {
    let b = *b;
    let sink = &mut *f.sink;
    let halfs = &b.halfs;
    let oid = &b.oid;
    let cloid = &b.cloid;
    let asset = &b.asset;
    let users = &b.users;
    let price = &b.price;
    let size = &b.size;
    fmt::write(
        sink,
        format_args!(
            "Book {{ halfs: {halfs:?}, oid_to_key: {oid:?}, cloid_tracker: {cloid:?}, \
             book_orders: {orders:?}, asset: {asset:?}, user_states: {users:?} \
             last_trade_px: {price:?}, total_sz: {size:?} }}",
            orders = Orders::<V>::collect(Scan {
                iter: b.slots.iter(),
                index: 0,
                occupied: b.occupied,
            }),
        ),
    )
}
#[no_mangle]
#[inline(never)]
pub fn book_a(b: &&Book<3>, f: &mut Output<'_>) -> fmt::Result {
    diagnostic(b, f)
}
#[no_mangle]
#[inline(never)]
pub fn book_b(b: &&Book<4>, f: &mut Output<'_>) -> fmt::Result {
    diagnostic(b, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    type B = Book<3>;
    #[test]
    fn book_layout() {
        assert_eq!(size_of::<B>(), 0x120);
        assert_eq!(size_of::<Orders<3>>(), 0x20);
        assert_eq!(size_of::<Slot<3>>(), 0x110);
        assert_eq!(
            [
                offset_of!(B, oid),
                offset_of!(B, cloid),
                offset_of!(B, slots),
                offset_of!(B, occupied),
                offset_of!(B, halfs),
                offset_of!(B, users),
                offset_of!(B, price),
                offset_of!(B, asset),
                offset_of!(B, size)
            ],
            [0, 0x38, 0x80, 0x98, 0xa8, 0xe8, 0x108, 0x110, 0x118]
        );
    }
    fn book<const V: u8>(n: usize) -> Book<V> {
        let mut slots: Vec<Slot<V>> = (0..n).map(|_| Slot([0; 34])).collect();
        slots.insert(0, Slot([0x100000002; 34]));
        Book {
            oid: Field([0; 7]),
            cloid: Field([0; 9]),
            slots,
            occupied: n,
            reserved: 0,
            halfs: SideMap([Half([0; 4]), Half([0; 4])]),
            users: Field([0; 4]),
            price: Field([0]),
            asset: Field([0]),
            size: Field([0]),
        }
    }
    #[test]
    fn ordered_live_slots() {
        for n in [0, 1, 63, 64, 65, 100] {
            let b = book::<3>(n);
            let items = Orders::<3>::collect(Scan {
                iter: b.slots.iter(),
                index: 0,
                occupied: b.occupied,
            });
            let ids: Vec<_> = match &*items.0 {
                L1Map::Small(v) => {
                    assert!(n <= 64);
                    v.iter().map(|(i, _)| *i).collect()
                }
                L1Map::Large(v) => {
                    assert!(n > 64);
                    v.keys().copied().collect()
                }
            };
            assert_eq!(ids, (1..=n).collect::<Vec<_>>());
        }
    }
    struct Error;
    impl fmt::Write for Error {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }
    struct Unwind;
    impl fmt::Write for Unwind {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            panic!("intentional sink unwind")
        }
    }
    #[test]
    fn success_error_and_unwind() {
        for n in [0, 1, 64, 65] {
            let a = book::<3>(n);
            let b = book::<4>(n);
            let mut s = String::new();
            book_a(
                &&a,
                &mut Output {
                    sink: &mut s,
                    options: 0,
                },
            )
            .unwrap();
            assert!(s.starts_with("Book { halfs: SideMap(Bid => "));
            assert!(s.contains(" last_trade_px: "));
            assert_eq!(s.contains(", book_orders: {}, asset:"), n == 0);
            assert!(book_b(
                &&b,
                &mut Output {
                    sink: &mut Error,
                    options: 0
                }
            )
            .is_err());
            assert!(std::panic::catch_unwind(|| book_a(
                &&a,
                &mut Output {
                    sink: &mut Unwind,
                    options: 0
                }
            ))
            .is_err());
            assert!(std::panic::catch_unwind(|| book_b(
                &&b,
                &mut Output {
                    sink: &mut Unwind,
                    options: 0
                }
            ))
            .is_err());
        }
    }
}
