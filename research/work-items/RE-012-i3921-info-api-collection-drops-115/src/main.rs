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
type Token = u64;
#[repr(C)]
pub struct Balance {
    pub basis: f64,
    pub value: f64,
}
#[repr(C)]
pub struct State {
    pub borrow: Option<Balance>,
    pub supply: Option<Balance>,
}
pub enum TokenStates {
    Ring(VecDeque<(Token, State)>),
    Tree(BTreeMap<Token, State>),
}
#[repr(C)]
pub struct Health {
    pub factor: Option<f64>,
    pub states: TokenStates,
    pub health: f64,
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Summaries> as unsafe fn(*mut Summaries));
    std::hint::black_box(std::ptr::drop_in_place::<PerpMeta> as unsafe fn(*mut PerpMeta));
    std::hint::black_box(std::ptr::drop_in_place::<Web> as unsafe fn(*mut Web));
    std::hint::black_box(std::ptr::drop_in_place::<DeployReply> as unsafe fn(*mut DeployReply));
    std::hint::black_box(std::ptr::drop_in_place::<Health> as unsafe fn(*mut Health));
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn response_layout() {
        assert_eq!(offset_of!(Health, states), 16);
        assert_eq!(offset_of!(Health, health), 48);
        assert_eq!(size_of::<(Token, State)>(), 56);
        assert_eq!(offset_of!(State, supply), 24);
        assert_eq!(offset_of!(Balance, value), 8);
    }
    #[test]
    fn both_collections() {
        for count in [0, 1, 24] {
            let rows = || {
                (0..count).map(|key| {
                    (
                        key,
                        State {
                            borrow: None,
                            supply: Some(Balance {
                                basis: 0.,
                                value: 1.,
                            }),
                        },
                    )
                })
            };
            let mut ring: VecDeque<_> = rows().collect();
            if count > 0 {
                let first = ring.pop_front().unwrap();
                ring.push_back(first);
            }
            for states in [TokenStates::Tree(rows().collect()), TokenStates::Ring(ring)] {
                drop(std::hint::black_box(Health {
                    factor: None,
                    states,
                    health: 0.,
                }));
            }
        }
    }
}
pub struct Spec {
    pub name: String,
    pub decimals: [u8; 2],
}
pub struct DeployState {
    pub token: u64,
    pub spec: Spec,
    pub full_name: Option<String>,
    pub fee: f64,
    pub spots: Vec<u64>,
    pub max_supply: Option<f64>,
    pub hyperliquidity: f64,
    pub total: String,
    pub users: Vec<([u8; 20], u64)>,
    pub existing: Vec<[u64; 2]>,
    pub blacklist: Vec<[u8; 20]>,
}
#[repr(C)]
pub struct DeployReply {
    pub auction: [u64; 7],
    pub states: Vec<DeployState>,
}

#[test]
fn deployment_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(DeployReply, states), 56);
    assert_eq!(size_of::<DeployState>(), 216);
    assert_eq!(offset_of!(DeployState, spec), 16);
    assert_eq!(offset_of!(DeployState, full_name), 168);
    assert_eq!(offset_of!(DeployState, spots), 48);
    assert_eq!(offset_of!(DeployState, total), 72);
    assert_eq!(offset_of!(DeployState, users), 96);
    assert_eq!(offset_of!(DeployState, existing), 120);
    assert_eq!(offset_of!(DeployState, blacklist), 144);
    assert_eq!(offset_of!(DeployState, token), 192);
    assert_eq!(offset_of!(DeployState, fee), 200);
    assert_eq!(offset_of!(DeployState, hyperliquidity), 208);
}
#[test]
fn deployment_rows() {
    for n in [0, 1, 2] {
        let states = (0..n)
            .map(|id| DeployState {
                token: id,
                spec: Spec {
                    name: "X".into(),
                    decimals: [0, 0],
                },
                full_name: (id != 0).then(|| "Token".into()),
                fee: 0.,
                spots: vec![0],
                max_supply: None,
                hyperliquidity: 0.,
                total: String::new(),
                users: vec![([0; 20], 1)],
                existing: vec![[1, 2]],
                blacklist: vec![[0; 20]],
            })
            .collect();
        drop(std::hint::black_box(DeployReply {
            auction: [0; 7],
            states,
        }));
    }
}
pub struct Vault {
    pub name: String,
    pub address: [u8; 20],
}
pub struct Dex {
    pub total: f64,
    pub capped: std::collections::BTreeSet<String>,
    pub vaults: Vec<Vault>,
}
#[repr(C)]
pub struct Web {
    pub user: [u64; 10],
    pub dex: Vec<Dex>,
}

#[test]
fn web_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(Web, dex), 80);
    assert_eq!(size_of::<Dex>(), 56);
    assert_eq!(offset_of!(Dex, vaults), 0);
    assert_eq!(offset_of!(Dex, total), 24);
    assert_eq!(offset_of!(Dex, capped), 32);
    assert_eq!(size_of::<Vault>(), 48);
    assert_eq!(offset_of!(Vault, address), 24);
}
#[test]
fn web_rows() {
    for n in [0, 1, 25] {
        let dex = (0..n)
            .map(|id| Dex {
                total: 0.,
                capped: (0..id).map(|k| k.to_string()).collect(),
                vaults: vec![
                    Vault {
                        name: String::new(),
                        address: [0; 20],
                    },
                    Vault {
                        name: "v".into(),
                        address: [1; 20],
                    },
                ],
            })
            .collect();
        drop(std::hint::black_box(Web { user: [0; 10], dex }));
    }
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
pub enum Relation {
    Normal,
    Child,
    Parent(std::collections::BTreeSet<[u8; 20]>),
}
pub struct Summary {
    pub name: String,
    pub vault: [u8; 20],
    pub leader: [u8; 20],
    pub tvl: f64,
    pub closed: bool,
    pub relation: Relation,
    pub created: u64,
}
pub struct Summaries(pub Vec<Summary>);
#[test]
fn metadata_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Asset>(), 64);
    assert_eq!(offset_of!(Asset, name), 16);
    assert_eq!(offset_of!(Asset, table), 40);
    assert_eq!(offset_of!(PerpMeta, tables), 24);
    assert_eq!(offset_of!(PerpMeta, token), 56);
    assert_eq!(size_of::<(u64, Table)>(), 56);
    assert_eq!(offset_of!(Table, tiers), 24);
}
#[test]
fn metadata_rows() {
    for n in [0, 1, 16] {
        let pairs = || {
            (0..n).map(|i| {
                (
                    i,
                    Table {
                        description: i.to_string(),
                        tiers: vec![[1, 2]],
                    },
                )
            })
        };
        for tables in [
            Tables::Ring(pairs().collect()),
            Tables::Tree(pairs().collect()),
        ] {
            let universe = (0..n)
                .map(|table| Asset {
                    extra: [0; 2],
                    name: "X".into(),
                    table,
                    flags: [0; 2],
                })
                .collect();
            drop(std::hint::black_box(PerpMeta {
                universe,
                tables,
                token: 0,
            }));
        }
    }
}
#[test]
fn summary_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Summary>(), 120);
    assert_eq!(offset_of!(Summary, relation), 0);
    assert_eq!(offset_of!(Summary, name), 32);
    assert_eq!(offset_of!(Summary, tvl), 56);
    assert_eq!(offset_of!(Summary, created), 64);
    assert_eq!(offset_of!(Summary, vault), 72);
    assert_eq!(offset_of!(Summary, leader), 92);
    assert_eq!(offset_of!(Summary, closed), 112);
}
#[test]
fn summary_relationships() {
    for n in [0, 1, 24] {
        let addresses = (0..n).map(|i| [i; 20]).collect();
        let rows = [
            Relation::Normal,
            Relation::Child,
            Relation::Parent(addresses),
        ]
        .into_iter()
        .map(|relation| Summary {
            name: "v".into(),
            vault: [1; 20],
            leader: [2; 20],
            tvl: 0.,
            closed: false,
            relation,
            created: 0,
        })
        .collect();
        drop(std::hint::black_box(Summaries(rows)));
    }
}
