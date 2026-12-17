//! Rebuild of the node #115 named-agent erase 0x3be79a0 (names are inferred).
use chrono::NaiveDateTime as DT;
use indexmap::IndexMap;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::sync::LazyLock;

struct Jemalloc;
#[inline(always)]
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l);
        if f == 0 { found::je_malloc(l.size()) } else { found::je_mallocx(l.size(), f) }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        found::je_sdallocx(p, l.size(), flags(l))
    }
}
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub use found::{Address, Agent};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainAgent { until: Option<DT>, address: Address }
#[repr(C)]
pub struct Tracker {
    main: IndexMap<Address, MainAgent>,
    agents: IndexMap<Address, Vec<Agent>>,
    agent_to_user: IndexMap<Address, Address>,
    mid: [u64; 9],
    erased: IndexMap<Address, BTreeSet<(Address, DT)>>,
}
impl Tracker {
    #[inline(never)]
    pub fn erase(&mut self, user: &Address, now: &DT, name: &str) -> Result<(), E> {
        let agents = self.agents.entry(*user).or_default();
        let Some(i) = agents.iter().position(|a| a.name == name) else { return Err(E::V92) };
        let agent = agents.remove(i);
        let set = {
            let mut s = BTreeSet::new();
            s.insert((agent.address, found::deadline(now, 6.0)));
            s
        };
        self.erased.insert(*user, set);
        Ok(())
    }
}

/// Owners exempt from the named-agent cap (rodata 0x7c936d, three 20-byte keys).
use limits::UNLIMITED;
mod limits {
    use super::Address;
    pub static LU: std::sync::LazyLock<[u64; 3]> = std::sync::LazyLock::new(found::lu_init);
    pub static UNLIMITED: [Address; 3] = [
    Address([103, 125, 131, 26, 239, 83, 40, 25, 8, 82, 226, 79, 19, 196, 108, 172, 5, 249, 132, 231]),
    Address([60, 131, 165, 202, 227, 42, 5, 232, 140, 166, 160, 53, 14, 219, 84, 1, 148, 133, 26, 118]),
    Address([77, 191, 57, 77, 164, 179, 72, 184, 142, 128, 144, 210, 32, 81, 175, 131, 228, 203, 174, 244]),
];
}
/// Stand-in for the base-crate LazyLock at 0x64f01c0 (24-byte value, initializer 0x1568de0).
use limits::LU;

mod named {
    use super::*;
    impl Tracker {
        #[inline(never)]
        pub fn approve_named(&mut self, user: &Address, now: &DT, agent: Agent, bonus: u64) -> Result<(), E> {
            if agent.name.is_empty() || agent.name.len() > 16 {
                return Err(E::V86);
            }
            if self.agent_to_user.get(&agent.address).is_some() {
                return Err(E::V89);
            }
            let key = agent.address;
            let rows = self.agents.entry(*user).or_default();
            if let Some(row) = rows.iter_mut().find(|r| r.name == agent.name) {
                let old = row.address;
                *row = agent;
                let set = {
                    let mut s = BTreeSet::new();
                    s.insert((old, found::deadline(now, 6.0)));
                    s
                };
                self.erased.insert(*user, set);
            } else {
                let cap = bonus.saturating_mul(2).saturating_add(3);
                if !UNLIMITED.contains(user) && rows.len() as u64 >= cap {
                    LazyLock::force(&LU);
                    return Err(E::V90(cap));
                }
                rows.push(agent);
            }
            self.agent_to_user.insert(key, *user);
            Ok(())
        }
    }
}

mod ap {
    use super::*;
    impl Tracker {
    #[inline(never)]
    pub fn approve(&mut self, user: &Address, now: &DT, next: &MainAgent) -> Result<(), E> {
        let old = if next.address == Address::zero() {
            self.main.swap_remove(user)
        } else if let Some(owner) = self.agent_to_user.get(&next.address) {
            if user != owner {
                return Err(E::V84);
            }
            match self.main.get(user) {
                Some(m) if next.address == m.address => {}
                _ => return Err(E::V84),
            }
            self.main.insert(*user, *next);
            None
        } else {
            self.agent_to_user.insert(next.address, *user);
            self.main.insert(*user, *next)
        };
        if let Some(old) = old {
            let set = {
                let mut s = BTreeSet::new();
                s.insert((old.address, found::deadline(now, 6.0)));
                s
            };
            self.erased.insert(*user, set);
        }
        Ok(())
    }
    }
}

/// Shape of the shared error enum: u16 tag, 112 bytes, 418 variants.
#[derive(Debug)]
pub enum E {
    V0([u8; 6]),
    V1([u128; 6]),
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,
    V32,
    V33,
    V34,
    V35,
    V36,
    V37,
    V38,
    V39,
    V40,
    V41,
    V42,
    V43,
    V44,
    V45,
    V46,
    V47,
    V48,
    V49,
    V50,
    V51,
    V52,
    V53,
    V54,
    V55,
    V56,
    V57,
    V58,
    V59,
    V60,
    V61,
    V62,
    V63,
    V64,
    V65,
    V66,
    V67,
    V68,
    V69,
    V70,
    V71,
    V72,
    V73,
    V74,
    V75,
    V76,
    V77,
    V78,
    V79,
    V80,
    V81,
    V82,
    V83,
    V84,
    V85,
    V86,
    V87,
    V88,
    V89,
    V90(u64),
    V91,
    V92,
    V93,
    V94,
    V95,
    V96,
    V97,
    V98,
    V99,
    V100,
    V101,
    V102,
    V103,
    V104,
    V105,
    V106,
    V107,
    V108,
    V109,
    V110,
    V111,
    V112,
    V113,
    V114,
    V115,
    V116,
    V117,
    V118,
    V119,
    V120,
    V121,
    V122,
    V123,
    V124,
    V125,
    V126,
    V127,
    V128,
    V129,
    V130,
    V131,
    V132,
    V133,
    V134,
    V135,
    V136,
    V137,
    V138,
    V139,
    V140,
    V141,
    V142,
    V143,
    V144,
    V145,
    V146,
    V147,
    V148,
    V149,
    V150,
    V151,
    V152,
    V153,
    V154,
    V155,
    V156,
    V157,
    V158,
    V159,
    V160,
    V161,
    V162,
    V163,
    V164,
    V165,
    V166,
    V167,
    V168,
    V169,
    V170,
    V171,
    V172,
    V173,
    V174,
    V175,
    V176,
    V177,
    V178,
    V179,
    V180,
    V181,
    V182,
    V183,
    V184,
    V185,
    V186,
    V187,
    V188,
    V189,
    V190,
    V191,
    V192,
    V193,
    V194,
    V195,
    V196,
    V197,
    V198,
    V199,
    V200,
    V201,
    V202,
    V203,
    V204,
    V205,
    V206,
    V207,
    V208,
    V209,
    V210,
    V211,
    V212,
    V213,
    V214,
    V215,
    V216,
    V217,
    V218,
    V219,
    V220,
    V221,
    V222,
    V223,
    V224,
    V225,
    V226,
    V227,
    V228,
    V229,
    V230,
    V231,
    V232,
    V233,
    V234,
    V235,
    V236,
    V237,
    V238,
    V239,
    V240,
    V241,
    V242,
    V243,
    V244,
    V245,
    V246,
    V247,
    V248,
    V249,
    V250,
    V251,
    V252,
    V253,
    V254,
    V255,
    V256,
    V257,
    V258,
    V259,
    V260,
    V261,
    V262,
    V263,
    V264,
    V265,
    V266,
    V267,
    V268,
    V269,
    V270,
    V271,
    V272,
    V273,
    V274,
    V275,
    V276,
    V277,
    V278,
    V279,
    V280,
    V281,
    V282,
    V283,
    V284,
    V285,
    V286,
    V287,
    V288,
    V289,
    V290,
    V291,
    V292,
    V293,
    V294,
    V295,
    V296,
    V297,
    V298,
    V299,
    V300,
    V301,
    V302,
    V303,
    V304,
    V305,
    V306,
    V307,
    V308,
    V309,
    V310,
    V311,
    V312,
    V313,
    V314,
    V315,
    V316,
    V317,
    V318,
    V319,
    V320,
    V321,
    V322,
    V323,
    V324,
    V325,
    V326,
    V327,
    V328,
    V329,
    V330,
    V331,
    V332,
    V333,
    V334,
    V335,
    V336,
    V337,
    V338,
    V339,
    V340,
    V341,
    V342,
    V343,
    V344,
    V345,
    V346,
    V347,
    V348,
    V349,
    V350,
    V351,
    V352,
    V353,
    V354,
    V355,
    V356,
    V357,
    V358,
    V359,
    V360,
    V361,
    V362,
    V363,
    V364,
    V365,
    V366,
    V367,
    V368,
    V369,
    V370,
    V371,
    V372,
    V373,
    V374,
    V375,
    V376,
    V377,
    V378,
    V379,
    V380,
    V381,
    V382,
    V383,
    V384,
    V385,
    V386,
    V387,
    V388,
    V389,
    V390,
    V391,
    V392,
    V393,
    V394,
    V395,
    V396,
    V397,
    V398,
    V399,
    V400,
    V401,
    V402,
    V403,
    V404,
    V405,
    V406,
    V407,
    V408,
    V409,
    V410,
    V411,
    V412,
    V413,
    V414,
    V415,
    V416,
    V417,
}

// Second users of the two map types: they keep the map helpers out of line, as in the target.
#[inline(never)]
fn get_a(t: &mut Tracker, u: Address) { black_box(t.agents.get(&u).map(|v| v.len())); }
#[inline(never)]
fn ins_a(t: &mut Tracker, u: Address) { t.agents.insert(u, Vec::new()); }
#[inline(never)]
fn ent_a(t: &mut Tracker, u: Address) { t.agents.entry(u).or_default().clear(); }
#[inline(never)]
fn ins_b(t: &mut Tracker, u: Address) { t.erased.insert(u, BTreeSet::new()); }
#[inline(never)]
fn get_b(t: &mut Tracker, u: Address) { black_box(t.erased.get(&u).map(|v| v.len())); }
#[inline(never)]
fn set_b(t: &mut Tracker, u: Address) {
    if let Some(s) = t.erased.get_mut(&u) { s.insert((u, DT::default())); }
}

// Second users that keep the primary-map and reverse-map helpers out of line, as in the target:
// a second RawTable::find user (entry) and more erase_index users (pop, swap_remove_index).
mod sib {
    use super::*;
    #[inline(never)]
    pub fn rem_m(t: &mut Tracker, u: Address) { black_box(t.main.swap_remove(&u)); }
    #[inline(never)]
    pub fn ent_u(t: &mut Tracker, u: Address) { black_box(t.agent_to_user.entry(u).or_insert(u)); }
    pub fn pops(t: &mut Tracker, u: Address) {
        black_box(t.agents.pop());
        black_box(t.erased.pop());
        black_box(t.agent_to_user.pop());
        black_box(t.agents.swap_remove_index(0));
        black_box(u);
    }
    pub fn get_u(t: &mut Tracker, u: Address) { black_box(t.agent_to_user.get(&u)); }
}
use sib::*;

fn agent(name: &str, n: u8) -> Agent { Agent { name: name.into(), until: DT::default(), address: Address([n; 20]) } }

fn main() {
    let erase: fn(&mut Tracker, &Address, &DT, &str) -> Result<(), E> = black_box(Tracker::erase);
    let approve: fn(&mut Tracker, &Address, &DT, &MainAgent) -> Result<(), E> = black_box(Tracker::approve);
    let named: fn(&mut Tracker, &Address, &DT, Agent, u64) -> Result<(), E> = black_box(Tracker::approve_named);
    let mut t = Tracker { main: IndexMap::new(), agents: IndexMap::new(), agent_to_user: IndexMap::new(), mid: [0; 9], erased: IndexMap::new() };
    black_box(&mut t);
    let other = black_box(Address([1; 20]));
    for f in [get_a, ins_a, ent_a, ins_b, get_b, set_b, rem_m, get_u, ent_u, pops] { black_box(f as fn(&mut Tracker, Address))(&mut t, other); }

    // Behavior: first match only, order kept, follow-up set replaced, a miss keeps the created row.
    let user = black_box(Address([2; 20]));
    let now = DT::default();
    t.agents.insert(user, vec![agent("a", 3), agent("b", 4), agent("a", 5), agent("c", 6)]);
    assert!(erase(&mut t, &user, &now, "a").is_ok());
    let left: Vec<u8> = t.agents[&user].iter().map(|a| a.address.0[0]).collect();
    assert_eq!(left, [4, 5, 6]);
    let six = now + chrono::TimeDelta::seconds(6);
    assert_eq!(t.erased[&user].iter().copied().collect::<Vec<_>>(), [(Address([3; 20]), six)]);
    assert!(erase(&mut t, &user, &DT::MAX, "c").is_ok());
    assert_eq!(t.erased[&user].iter().copied().collect::<Vec<_>>(), [(Address([6; 20]), DT::MAX)]);
    assert!(matches!(erase(&mut t, &user, &now, "zz"), Err(E::V92)));
    let absent = Address([7; 20]);
    assert!(matches!(erase(&mut t, &absent, &now, "a"), Err(E::V92)));
    assert!(t.agents[&absent].is_empty() && !t.erased.contains_key(&absent));
    // Approval: a new key binds the reverse map (a third user then gets 0x54); replacing the key schedules the
    // displaced one at now + 6 s; the zero key removes the primary and schedules it (here with now = MAX).
    let k9 = MainAgent { until: Some(now), address: Address([9; 20]) };
    let k8 = MainAgent { until: None, address: Address([8; 20]) };
    let fresh = Address([10; 20]);
    assert!(approve(&mut t, &fresh, &now, &k9).is_ok());
    assert!(approve(&mut t, &fresh, &now, &k9).is_ok());
    assert!(matches!(approve(&mut t, &user, &now, &k9), Err(E::V84)));
    assert!(approve(&mut t, &fresh, &now, &k8).is_ok());
    assert_eq!(t.erased[&fresh].iter().copied().collect::<Vec<_>>(), [(k9.address, six)]);
    assert!(approve(&mut t, &fresh, &DT::MAX, &MainAgent { until: None, address: Address::zero() }).is_ok());
    assert_eq!(t.erased[&fresh].iter().copied().collect::<Vec<_>>(), [(k8.address, DT::MAX)]);
    assert!(named(&mut t, &user, &now, agent("n", 11), 0).is_ok());
    // Named approval: 1..=16 byte names (0x56), a bound key (0x59), cap 2*bonus+3 (0x5a carries the cap), rename schedules.
    assert!(matches!(named(&mut t, &user, &now, agent("", 20), 0), Err(E::V86)));
    assert!(matches!(named(&mut t, &user, &now, agent("abcdefghijklmnopq", 20), 0), Err(E::V86)));
    assert!(matches!(named(&mut t, &user, &now, agent("dup", 11), 0), Err(E::V89)));
    assert!(matches!(named(&mut t, &user, &now, agent("m", 12), 0), Err(E::V90(3))));
    assert!(named(&mut t, &user, &now, agent("m", 12), 1).is_ok());
    assert!(named(&mut t, &user, &now, agent("n", 13), 0).is_ok());
    assert_eq!(t.erased[&user].iter().copied().collect::<Vec<_>>(), [(Address([11; 20]), six)]);
    assert_eq!(t.agents[&user].len(), 4);
    println!("behavior ok {} {} {:?}", t.main.len(), t.mid.len(), t.agents[&user][0].until);
}
