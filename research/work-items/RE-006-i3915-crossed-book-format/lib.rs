//! RE-006 #3915. Book and SideMap diagnostic formatters.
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

// Model the same callback at the observed formatter ABI boundary. This
// makes the two sink loads explicit without relying on Formatter internals.
#[inline(always)]
fn side<const V: u8>(pair: &&SideMap<V>, out: &mut Output<'_>) -> fmt::Result {
    let pair = *pair;
    fmt::write(out.sink, sides!(pair))
}
#[no_mangle]
pub fn side_a(pair: &&SideMap<3>, out: &mut Output<'_>) -> fmt::Result {
    side(pair, out)
}
#[no_mangle]
pub fn side_b(pair: &&SideMap<4>, out: &mut Output<'_>) -> fmt::Result {
    side(pair, out)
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

enum Storage<'a, const V: u8> {
    Small(Vec<(usize, &'a Slot<V>)>),
    Large(std::collections::BTreeMap<usize, &'a Slot<V>>),
}
// Keep the observed shared normal/unwind cleanup boundary out of line.
#[repr(transparent)]
struct Orders<'a, const V: u8>(std::mem::ManuallyDrop<Storage<'a, V>>);

impl<const V: u8> Drop for Orders<'_, V> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: private wrapper, initialized once in collect. This is the only
        // destruction path and no field is read after this call.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}

impl<const V: u8> Debug for Orders<'_, V> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.0 {
            Storage::Small(items) => f.debug_map().entries(items.iter().copied()).finish(),
            Storage::Large(tree) => tree.fmt(f),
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
#[inline(never)]
fn collect<const V: u8>(scan: Scan<'_, V>) -> Orders<'_, V> {
    let items: Vec<_> = scan.collect();
    let storage = if items.len() <= 64 {
        Storage::Small(items)
    } else {
        Storage::Large(items.into_iter().collect())
    };
    Orders(std::mem::ManuallyDrop::new(storage))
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
            orders = collect::<V>(Scan {
                iter: b.slots.iter(),
                index: 0,
                occupied: b.occupied,
            }),
        ),
    )
}
#[no_mangle]
pub fn book_a(b: &&Book<3>, f: &mut Output<'_>) -> fmt::Result {
    diagnostic(b, f)
}
#[no_mangle]
pub fn book_b(b: &&Book<4>, f: &mut Output<'_>) -> fmt::Result {
    diagnostic(b, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn side_order_and_adapter() {
        let map = SideMap([Half([11; 4]), Half([22; 4])]);
        let mut result = String::new();
        side_b(
            &&map,
            &mut Output {
                sink: &mut result,
                options: 0,
            },
        )
        .unwrap();
        assert_eq!(format!("{map:?}"), result);
        assert!(result.starts_with("SideMap(Bid => "));
        assert!(result.find("[11,").unwrap() < result.find(", Ask => ").unwrap());
        assert!(result.find(", Ask => ").unwrap() < result.find("[22,").unwrap());
    }

    #[test]
    fn address_projections() {
        type B = Book<3>;
        assert_eq!(size_of::<Slot<3>>(), 0x110);
        assert_eq!(size_of::<B>(), 0x120);
        assert_eq!(size_of::<Orders<3>>(), 32);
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

    #[test]
    fn scan_keeps_slot_numbers_and_checks_low_word() {
        for len in [0, 1, 64, 65] {
            let mut slots: Vec<Slot<4>> = (0..len).map(|_| Slot([0; 34])).collect();
            slots.insert(0, Slot([0x1_0000_0002; 34]));
            let orders = collect(Scan {
                iter: slots.iter(),
                index: 0,
                occupied: len,
            });
            let keys: Vec<_> = match &*orders.0 {
                Storage::Small(v) => {
                    assert!(len <= 64);
                    v.iter().map(|p| p.0).collect()
                }
                Storage::Large(m) => {
                    assert!(len > 64);
                    m.keys().copied().collect()
                }
            };
            assert_eq!(keys, (1..=len).collect::<Vec<_>>());
        }
    }

    #[test]
    fn empty_diagnostic_and_failing_writer() {
        let b = Book {
            oid: Field([0; 7]),
            cloid: Field([0; 9]),
            slots: vec![],
            occupied: 0,
            reserved: 0,
            halfs: SideMap([Half([0; 4]), Half([0; 4])]),
            users: Field([0; 4]),
            price: Field([0]),
            asset: Field([0]),
            size: Field([0]),
        };
        let mut s = String::new();
        book_a(
            &&b,
            &mut Output {
                sink: &mut s,
                options: 0,
            },
        )
        .unwrap();
        assert!(s.contains(", book_orders: {}, asset: "));
        assert!(s.contains(") last_trade_px: "));
        struct Fail;
        impl fmt::Write for Fail {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        assert!(book_a(
            &&b,
            &mut Output {
                sink: &mut Fail,
                options: 0
            }
        )
        .is_err());
    }
}
