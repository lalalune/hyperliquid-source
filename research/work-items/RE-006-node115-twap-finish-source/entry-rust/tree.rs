use std::collections::{BTreeMap, VecDeque};

#[repr(C, align(8))]
pub struct Order(pub [u8; 34], pub bool, pub [u8; 69]);
use std::collections::btree_map::Entry;
use std::mem::{replace, take};
type Ring = VecDeque<(u64, Order)>;
pub enum Orders {
    Small(Ring),
    Large(BTreeMap<u64, Order>),
}
use std::collections::btree_map::{OccupiedEntry, VacantEntry};
enum Hit<'a> {
    Ring(&'a mut Ring, usize),
    Tree(OccupiedEntry<'a, u64, Order>),
}
enum Miss<'a> {
    Ring(&'a mut Ring, usize, u64),
    Tree(VacantEntry<'a, u64, Order>),
}
impl<'a> Hit<'a> {
    #[inline(always)]
    fn value(self) -> &'a mut Order {
        match self {
            Self::Ring(q, i) => &mut q.get_mut(i).expect("Out of bounds access").1,
            Self::Tree(e) => e.into_mut(),
        }
    }
}
impl<'a> Miss<'a> {
    #[inline(always)]
    fn put(self, v: Order) -> Hit<'a> {
        match self {
            Self::Ring(q, i, k) => {
                q.insert(i, (k, v));
                Hit::Ring(q, i)
            }
            Self::Tree(e) => Hit::Tree(e.insert_entry(v)),
        }
    }
}
#[inline]
fn shrink(m: &mut Orders) {
    if let Orders::Large(t) = m {
        if t.len() < 32 {
            *m = Orders::Small(take(t).into_iter().collect());
        }
    }
}
#[inline(always)]
fn entry(m: &mut Orders, k: u64) -> Result<Hit<'_>, Miss<'_>> {
    shrink(m);
    let index = if let Orders::Small(q) = m {
        let pos = q.binary_search_by(|x| x.0.cmp(&k));
        if pos.is_err() && q.len() >= 64 {
            *m = Orders::Large(take(q).into_iter().collect());
        }
        Some(pos)
    } else {
        None
    };
    match m {
        Orders::Small(q) => match index.unwrap() {
            Ok(i) => Ok(Hit::Ring(q, i)),
            Err(i) => Err(Miss::Ring(q, i, k)),
        },
        Orders::Large(t) => match t.entry(k) {
            Entry::Occupied(e) => Ok(Hit::Tree(e)),
            Entry::Vacant(e) => Err(Miss::Tree(e)),
        },
    }
}
pub fn insert(m: &mut Orders, k: u64, v: Order) -> Option<Order> {
    match entry(m, k) {
        Ok(e) => Some(replace(e.value(), v)),
        Err(e) => {
            e.put(v).value();
            None
        }
    }
}
