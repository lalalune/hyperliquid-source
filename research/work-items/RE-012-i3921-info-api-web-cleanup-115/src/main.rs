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
pub struct Vault {
    pub name: String,
    pub address: [u8; 20],
}
#[repr(C)]
pub struct Asset {
    pub extra: [u64; 2],
    pub name: String,
    pub table: u64,
    pub flags: [u64; 2],
}
pub struct Table {
    pub description: String,
    pub tiers: Vec<[u64; 2]>,
}
pub enum Tables {
    Ring(VecDeque<(u64, Table)>),
    Tree(BTreeMap<u64, Table>),
}
#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<Asset>,
    pub tables: Tables,
    pub token: u64,
}
#[repr(C)]
pub struct Twap {
    pub prefix: [u64; 2],
    pub coin: String,
    pub rest: [u64; 10],
}
pub enum Twaps {
    Ring(VecDeque<(u64, Twap)>),
    Tree(BTreeMap<u64, Twap>),
}
pub enum WebAmounts {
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
pub struct WebSpot {
    pub margin_ratio: Option<f64>,
    pub balances: Vec<TokenBalance>,
    pub escrows: Vec<(String, [u64; 2])>,
    pub borrow: Option<WebAmounts>,
    pub supply: Option<WebAmounts>,
    pub available: Option<WebAmounts>,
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
#[repr(C)]
pub struct Order {
    pub coin: String,
    pub trigger: String,
    pub children: Vec<Order>,
    pub kind: String,
    pub rest: [u64; 9],
}
#[repr(C)]
pub struct SpotCtx {
    pub mid: Option<u64>,
    pub coin: String,
    pub rest: [u64; 6],
}
pub struct OpenOrders(pub Vec<Order>);

// The dispatcher passes the heap pointer directly. Taking ownership frees the
// nested fields before the outer allocation on both return and unwind.
pub fn release(_web: Box<Content>) {}
pub struct Content {
    pub clearing: Clearing,
    pub vaults: Vec<Vault>,
    pub equity: u64,
    pub orders: Vec<Order>,
    pub until: Option<u64>,
    pub ledger: u64,
    pub meta: PerpMeta,
    pub contexts: Vec<[u64; 15]>,
    pub time: u64,
    pub twaps: Twaps,
    pub spot: WebSpot,
    pub spot_ctx: Vec<SpotCtx>,
    pub capped: std::collections::BTreeSet<String>,
    pub user: [u8; 20],
    pub agent: [u8; 21],
    pub is_vault: u8,
    pub opt_out: u8,
}

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<OpenOrders> as unsafe fn(*mut OpenOrders));
    std::hint::black_box(release as fn(Box<Content>));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn response_offsets() {
        assert_eq!(size_of::<Content>(), 0x248);
        assert_eq!(offset_of!(Content, until), 0);
        assert_eq!(offset_of!(Content, spot), 16);
        assert_eq!(offset_of!(Content, clearing), 0xb8);
        assert_eq!(offset_of!(Content, vaults), 0x128);
        assert_eq!(offset_of!(Content, orders), 0x140);
        assert_eq!(offset_of!(Content, meta), 0x158);
        assert_eq!(offset_of!(Content, contexts), 0x198);
        assert_eq!(offset_of!(Content, spot_ctx), 0x1b0);
        assert_eq!(offset_of!(Content, twaps), 0x1c8);
        assert_eq!(offset_of!(Content, equity), 0x1e8);
        assert_eq!(offset_of!(Content, ledger), 0x1f0);
        assert_eq!(offset_of!(Content, time), 0x1f8);
        assert_eq!(offset_of!(Content, capped), 0x200);
        assert_eq!(offset_of!(Content, user), 0x218);
        assert_eq!(offset_of!(Content, agent), 0x22c);
        assert_eq!(offset_of!(Content, is_vault), 0x241);
        assert_eq!(offset_of!(Content, opt_out), 0x242);
    }
    #[test]
    fn owned_rows() {
        assert_eq!(size_of::<Order>(), 168);
        assert_eq!(offset_of!(Order, children), 48);
        assert_eq!(offset_of!(Order, kind), 72);
        assert_eq!(size_of::<Position>(), 144);
        assert_eq!(offset_of!(Position, coin), 32);
        assert_eq!(size_of::<Twap>(), 120);
        assert_eq!(offset_of!(Twap, coin), 16);
        assert_eq!(size_of::<(u64, Twap)>(), 128);
        assert_eq!(size_of::<SpotCtx>(), 88);
        assert_eq!(offset_of!(SpotCtx, coin), 16);
        assert_eq!(size_of::<WebSpot>(), 168);
        assert_eq!(offset_of!(WebSpot, borrow), 64);
        assert_eq!(offset_of!(WebSpot, supply), 96);
        assert_eq!(offset_of!(WebSpot, available), 128);
    }
    fn order(children: Vec<Order>) -> Order {
        Order {
            coin: "X".into(),
            trigger: String::new(),
            kind: "Limit".into(),
            children,
            rest: [0; 9],
        }
    }
    #[test]
    fn drop_response() {
        for n in [0, 1, 16] {
            let pairs = || {
                (0..n).map(|id| {
                    (
                        id,
                        Twap {
                            prefix: [0; 2],
                            coin: "X".into(),
                            rest: [0; 10],
                        },
                    )
                })
            };
            let mut ring: VecDeque<_> = pairs().collect();
            if let Some(first) = ring.pop_front() {
                ring.push_back(first);
            }
            for twaps in [Twaps::Ring(ring), Twaps::Tree(pairs().collect())] {
                let content = Content {
                    clearing: Clearing {
                        positions: vec![],
                        rest: [0; 11],
                    },
                    vaults: vec![],
                    equity: 0,
                    orders: vec![order(vec![order(vec![])])],
                    until: None,
                    ledger: 0,
                    meta: PerpMeta {
                        universe: vec![],
                        tables: Tables::Tree(BTreeMap::new()),
                        token: 0,
                    },
                    contexts: vec![],
                    time: 0,
                    twaps,
                    spot: WebSpot {
                        margin_ratio: None,
                        balances: vec![],
                        escrows: vec![],
                        enabled: None,
                        borrow: Some(WebAmounts::Tree([(1, 2.)].into())),
                        supply: Some(WebAmounts::Ring([(2, 1.)].into())),
                        available: None,
                    },
                    spot_ctx: vec![SpotCtx {
                        mid: None,
                        coin: "Y".into(),
                        rest: [0; 6],
                    }],
                    capped: ["X".into()].into(),
                    user: [0; 20],
                    agent: [0; 21],
                    is_vault: 0,
                    opt_out: 0,
                };
                release(std::hint::black_box(Box::new(content)));
            }
        }
    }
}
