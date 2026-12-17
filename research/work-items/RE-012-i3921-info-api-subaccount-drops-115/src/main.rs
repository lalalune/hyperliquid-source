// The release comparison emits objects only. Tests use the host allocator.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};

    unsafe extern "C" {
        fn mallocx(n: usize, flags: i32) -> *mut u8;
        fn sdallocx(p: *mut u8, n: usize, flags: i32);
    }
    struct Alloc;
    unsafe impl GlobalAlloc for Alloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            mallocx(l.size(), flags(l))
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            sdallocx(p, l.size(), flags(l))
        }
    }
    fn flags(l: Layout) -> i32 {
        if l.align() <= 8 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    #[global_allocator]
    static A: Alloc = Alloc;
}
use std::collections::{BTreeMap, VecDeque};
pub enum Amounts {
    Ring(VecDeque<(u64, f64)>),
    Tree(BTreeMap<u64, f64>),
}
#[repr(C)]
pub struct TokenBalance {
    pub prefix: [u64; 10],
    pub coin: String,
    pub rest: [u64; 3],
}
#[repr(C)]
pub struct Spot {
    pub margin_ratio: Option<f64>,
    pub balances: Vec<TokenBalance>,
    pub escrows: Vec<(String, [u64; 2])>,
    pub borrow: Option<Amounts>,
    pub supply: Option<Amounts>,
    pub available: Option<Amounts>,
    pub enabled: Option<bool>,
}
#[repr(C)]
pub struct Position {
    pub prefix: [u64; 4],
    pub coin: String,
    pub rest: [u64; 11],
}
#[repr(C)]
pub struct Clearing {
    pub positions: Vec<Position>,
    pub rest: [u64; 11],
}
pub struct Single {
    pub name: String,
    pub user: [u8; 20],
    pub master: [u8; 20],
    pub clearing: Clearing,
    pub spot: Spot,
}
pub struct Reply(pub Option<Vec<Single>>);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Batch> as unsafe fn(*mut Batch));
    std::hint::black_box(std::ptr::drop_in_place::<Reply> as unsafe fn(*mut Reply));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layouts() {
        assert_eq!(size_of::<Reply>(), 24);
        assert_eq!(size_of::<Single>(), 344);
        assert_eq!(offset_of!(Single, spot), 0);
        assert_eq!(offset_of!(Single, name), 168);
        assert_eq!(offset_of!(Single, clearing), 192);
        assert_eq!(offset_of!(Single, user), 304);
        assert_eq!(offset_of!(Single, master), 324);
        assert_eq!(size_of::<Clearing>(), 112);
        assert_eq!(size_of::<Position>(), 144);
        assert_eq!(offset_of!(Position, coin), 32);
        assert_eq!(size_of::<Spot>(), 168);
        assert_eq!(offset_of!(Spot, balances), 16);
        assert_eq!(offset_of!(Spot, escrows), 40);
        assert_eq!(offset_of!(Spot, borrow), 64);
        assert_eq!(offset_of!(Spot, supply), 96);
        assert_eq!(offset_of!(Spot, available), 128);
        assert_eq!(offset_of!(Spot, enabled), 160);
        assert_eq!(size_of::<TokenBalance>(), 128);
        assert_eq!(offset_of!(TokenBalance, coin), 80);
        assert_eq!(size_of::<(String, [u64; 2])>(), 40);
    }

    pub(super) fn row(n: usize) -> Single {
        let pairs = || (0..n).map(|k| (k as u64, 0.0));
        Single {
            name: "sub".into(),
            user: [0; 20],
            master: [1; 20],
            clearing: Clearing {
                positions: (0..n)
                    .map(|_| Position {
                        prefix: [0; 4],
                        coin: "X".into(),
                        rest: [0; 11],
                    })
                    .collect(),
                rest: [0; 11],
            },
            spot: Spot {
                margin_ratio: None,
                balances: (0..n)
                    .map(|_| TokenBalance {
                        prefix: [0; 10],
                        coin: "Y".into(),
                        rest: [0; 3],
                    })
                    .collect(),
                escrows: vec![("Z".into(), [0; 2])],
                borrow: Some(Amounts::Ring(pairs().collect())),
                supply: Some(Amounts::Tree(pairs().collect())),
                available: None,
                enabled: Some(false),
            },
        }
    }

    #[test]
    fn missing_empty_and_populated() {
        for rows in [
            None,
            Some(vec![]),
            Some(Vec::with_capacity(2)),
            Some(vec![row(0), row(1), row(24)]),
        ] {
            drop(std::hint::black_box(Reply(rows)));
        }
    }
}

pub enum DexStates {
    Ring(VecDeque<(String, Clearing)>),
    Tree(BTreeMap<String, Clearing>),
}
pub struct Multi {
    pub name: String,
    pub user: [u8; 20],
    pub master: [u8; 20],
    pub states: DexStates,
    pub spot: Spot,
    pub abstraction: Option<u8>,
}
pub struct Batch(pub Option<Vec<Multi>>);

#[test]
fn multi_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Multi>(), 272);
    assert_eq!(offset_of!(Multi, spot), 0);
    assert_eq!(offset_of!(Multi, name), 168);
    assert_eq!(offset_of!(Multi, states), 192);
    assert_eq!(offset_of!(Multi, user), 224);
    assert_eq!(offset_of!(Multi, master), 244);
    assert_eq!(offset_of!(Multi, abstraction), 264);
    assert_eq!(size_of::<(String, Clearing)>(), 136);
}

#[test]
fn multi_states() {
    drop(std::hint::black_box(Batch(None)));
    for n in [0, 1, 16] {
        let pairs = || (0..n).map(|i| (i.to_string(), tests::row(i).clearing));
        let mut ring: VecDeque<_> = pairs().collect();
        if let Some(first) = ring.pop_front() {
            ring.push_back(first);
        }
        let rows = [DexStates::Tree(pairs().collect()), DexStates::Ring(ring)]
            .into_iter()
            .map(|states| Multi {
                name: "multi".into(),
                user: [0; 20],
                master: [1; 20],
                states,
                spot: tests::row(n).spot,
                abstraction: None,
            })
            .collect();
        drop(std::hint::black_box(Batch(Some(rows))));
    }
}
