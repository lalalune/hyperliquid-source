//! Stand-in for node 115 0x2703230: the IntoIter<Order>::fold of a clearinghouse batch collect. Names are stand-ins. MIT.
#![allow(dead_code)]
#[global_allocator]
static G: jem_abi::Jemalloc = jem_abi::Jemalloc;
use std::hint::black_box as bb;

pub type Address = [u8; 20];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side { A, B, C }

#[derive(Clone, Copy, Debug)]
pub struct Kind { pub a: Side, pub b: [u8; 8], pub c: u8, pub d: [u8; 6] }

#[derive(Clone, Copy, Debug)]
pub struct Order { pub head: Option<u64>, pub kind: Kind, pub x20: u64, pub time: u64, pub tail: [u64; 3] }

pub struct Extra { pub v: Vec<[u64; 4]>, pub x: u64, pub a: Address }
impl Clone for Extra {
    fn clone(&self) -> Self { Extra { v: self.v[..self.v.len()].to_vec(), x: self.x, a: self.a } }
}

#[derive(Debug)]
pub enum Error {
    E0(String),
    E1([u64; 13]),
    E2(u8, [u8; 5]),
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11(String),
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22(String),
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32,
    E33(String),
    E34,
    E35,
    E36,
    E37,
    E38,
    E39,
    E40,
    E41,
    E42,
    E43,
    E44(String),
    E45,
    E46,
    E47,
    E48,
    E49,
    E50,
    E51,
    E52,
    E53,
    E54,
    E55(String),
    E56,
    E57,
    E58,
    E59,
    E60,
    E61,
    E62,
    E63,
    E64,
    E65,
    E66(String),
    E67,
    E68,
    E69,
    E70,
    E71,
    E72,
    E73,
    E74,
    E75,
    E76,
    E77(String),
    E78,
    E79,
    E80,
    E81,
    E82,
    E83,
    E84,
    E85,
    E86,
    E87,
    E88(String),
    E89,
    E90,
    E91,
    E92,
    E93,
    E94,
    E95,
    E96,
    E97,
    E98,
    E99(String),
    E100,
    E101,
    E102,
    E103,
    E104,
    E105,
    E106,
    E107,
    E108,
    E109,
    E110(String),
    E111,
    E112,
    E113,
    E114,
    E115,
    E116,
    E117,
    E118,
    E119,
    E120,
    E121(String),
    E122,
    E123,
    E124,
    E125,
    E126,
    E127,
    E128,
    E129,
    E130,
    E131,
    E132(String),
    E133,
    E134,
    E135,
    E136,
    E137,
    E138,
    E139,
    E140,
    E141,
    E142,
    E143(String),
    E144,
    E145,
    E146,
    E147,
    E148,
    E149,
    E150,
    E151,
    E152,
    E153,
    E154(String),
    E155,
    E156,
    E157,
    E158,
    E159,
    E160,
    E161,
    E162,
    E163,
    E164,
    E165(String),
    E166,
    E167,
    E168,
    E169,
    E170,
    E171,
    E172,
    E173,
    E174,
    E175,
    E176(String),
    E177,
    E178,
    E179,
    E180,
    E181,
    E182,
    E183,
    E184,
    E185,
    E186,
    E187(String),
    E188,
    E189,
    E190,
    E191,
    E192,
    E193,
    E194,
    E195,
    E196,
    E197,
    E198(String),
    E199,
    E200,
    E201,
    E202,
    E203,
    E204,
    E205,
    E206,
    E207,
    E208,
    E209(String),
    E210,
    E211,
    E212,
    E213,
    E214,
    E215,
    E216,
    E217,
    E218,
    E219,
    E220(String),
    E221,
    E222,
    E223,
    E224,
    E225,
    E226,
    E227,
    E228,
    E229,
    E230,
    E231(String),
    E232,
    E233,
    E234,
    E235,
    E236,
    E237,
    E238,
    E239,
    E240,
    E241,
    E242(String),
    E243,
    E244,
    E245,
    E246,
    E247,
    E248,
    E249,
    E250,
    E251,
    E252,
    E253(String),
    E254,
    E255,
    E256,
    E257,
    E258,
    E259,
    E260,
    E261,
    E262,
    E263,
    E264(String),
    E265,
    E266,
    E267,
    E268,
    E269,
    E270,
    E271,
    E272,
    E273,
    E274,
    E275(String),
    E276,
    E277,
    E278,
    E279,
    E280,
    E281,
    E282,
    E283,
    E284,
    E285,
    E286(String),
    E287,
    E288,
    E289,
    E290,
    E291,
    E292,
    E293,
    E294,
    E295,
    E296,
    E297(String),
    E298,
    E299,
    E300,
    E301,
    E302,
    E303,
    E304,
    E305,
    E306,
    E307,
    E308(String),
    E309,
    E310,
    E311,
    E312,
    E313,
    E314,
    E315,
    E316,
    E317,
    E318,
    E319(String),
    E320,
    E321,
    E322,
    E323,
    E324,
    E325,
    E326,
    E327,
    E328,
    E329,
    E330(String),
    E331,
    E332,
    E333,
    E334,
    E335,
    E336,
    E337,
    E338,
    E339,
    E340,
    E341(String),
    E342,
    E343,
    E344,
    E345,
    E346,
    E347,
    E348,
    E349,
    E350,
    E351,
    E352(String),
    E353,
    E354,
    E355,
    E356,
    E357,
    E358,
    E359,
    E360,
    E361,
    E362,
    E363(String),
    E364,
    E365,
    E366,
    E367,
    E368,
    E369,
    E370,
    E371,
    E372,
    E373,
    E374(String),
    E375,
    E376,
    E377,
    E378,
    E379,
    E380,
    E381,
    E382,
    E383,
    E384,
    E385(String),
    E386,
    E387,
    E388,
    E389,
    E390,
    E391,
    E392,
    E393,
    E394,
    E395,
    E396(String),
    E397,
    E398,
    E399,
    E400,
    E401,
    E402,
    E403,
    E404,
    E405,
    E406,
    E407(String),
    E408,
    E409,
    E410,
    E411,
    E412,
    E413,
    E414,
    E415,
    E416,
    E417,
}


pub enum Fee { No, Yes(u64), Part(u32) }
pub struct Half { pub o: Option<u64>, pub p: Option<u64>, pub fee: Fee, pub rest: [u64; 30] }
pub struct Fill { pub a: Half, pub b: Half, pub w: [u64; 6], pub z: u32, pub flag: u8 }
pub enum Book { Map(std::collections::BTreeMap<u64, Vec<u64>>), Q(std::collections::VecDeque<([u64; 3], Vec<u64>)>) }
pub struct Done { pub fills: Vec<Fill>, pub book: Book, pub v: u64, pub p: u64, pub q: u64, pub r: bool, pub flag: bool }
pub struct Block(pub [u64; 162]);
pub struct Inner { pub v: Vec<u64>, pub pad: [u64; 245] }
pub struct State { pub inner: Inner, pub blocks: Vec<Block> }
pub struct R(pub [u64; 6]);
pub struct Small { pub head: Option<u64>, pub x20: u64, pub flag: bool }
pub struct Action<'a> { pub order: Order, pub fills: Vec<Fill>, pub extra: Option<Extra>, pub i: &'a usize, pub opt: &'a Option<u32>, pub user: &'a Address }

pub mod engine {
    use super::*;
    #[inline(never)]
    pub fn handle(s: &State, a: Action) -> Result<Done, Error> {
        if s.inner.pad[1] == a.order.time { return Err(Error::E3); }
        Ok(Done { fills: a.fills, book: Book::Map(Default::default()), v: s.inner.pad[2].wrapping_add(*a.i as u64), p: a.order.x20, q: a.opt.unwrap_or(7) as u64, r: false, flag: a.user[0] == 0 })
    }
    #[inline(never)]
    pub fn settle(d: &Done, b: &Block) -> R { R([d.v, d.p, b.0[0], b.0[1], d.q, d.fills.len() as u64]) }
    #[inline(never)]
    pub fn fee2(s: &State, v: u32, time: u64, user: Address, dv: u64, sm: &Small) -> u64 { v as u64 ^ time ^ user[3] as u64 ^ dv ^ sm.x20 ^ s.inner.pad[3] }
}

pub mod qtys {
    #[derive(Clone, Copy)]
    pub struct Qty(pub u64);
    impl Qty {
        #[inline]
        pub fn add(&mut self, o: u64) {
            self.0 = match self.0.checked_add(o) { Some(v) => v, None => { ev::overflow(0); self.0.saturating_add(o) } }
        }
    }
}

pub mod fees {
    use super::*;
    pub fn fill_fee(f: &Fill) -> u64 { let h = if f.flag == 0 { &f.a } else { &f.b }; match h.fee { Fee::Yes(v) => v, _ => 0 } }
    pub fn sum(fills: &[Fill], t: &mut qtys::Qty) { for f in fills { t.add(fill_fee(f)); } }
}

pub mod clearinghouses {
    use super::*;
    #[inline(never)]
    pub fn run(state: &State, orders: Vec<Order>, user: &Address, extra: &Option<Extra>, opt: &Option<u32>, total: &mut qtys::Qty) -> Vec<Result<R, Error>> {
        orders.into_iter().enumerate().map(|(i, order)| {
            let flag = order.kind.a == Side::A && order.kind.c == 2;
            let r = engine::handle(state, Action { user: &{ *user }, extra: extra.clone(), opt: &{ *opt }, i: &i, order, fills: Vec::new() });
            let done = r?;
            fees::sum(&done.fills, total);
            if let Some(v) = *opt {
                if done.flag {
                    total.add(engine::fee2(state, v, order.time, *user, done.v, &Small { head: order.head, x20: order.x20, flag }));
                }
            }
            let block = state.blocks.get((order.time / 10000) as usize).ok_or(Error::E342).unwrap();
            Ok(engine::settle(&done, block))
        }).collect()
    }
    #[inline(never)]
    pub fn drain(v: Vec<Done>) { v.into_iter().for_each(|d| drop(bb(d))) }
}

macro_rules! off { ($t:ty, $($f:tt).+) => { println!("{} {} {:#x}", stringify!($t), stringify!($($f).+), core::mem::offset_of!($t, $($f).+)) } }

fn main() {
    if std::env::args().count() > 1 {
        off!(Order, head); off!(Order, kind); off!(Order, x20); off!(Order, time); off!(Order, tail); off!(Kind, c); off!(Kind, d);
        off!(Extra, x); off!(Extra, a); off!(Fill, flag); off!(Fill, b); off!(Half, fee); off!(Done, v); off!(Done, flag); off!(Done, book);
        off!(State, blocks); off!(Action, fills); off!(Action, extra); off!(Action, i); off!(Action, opt); off!(Action, user);
        println!("sizes order {:#x} fill {:#x} done {:#x} rdone {:#x} rr {:#x} err {:#x} action {:#x} extra {:#x}", core::mem::size_of::<Order>(), core::mem::size_of::<Fill>(), core::mem::size_of::<Done>(), core::mem::size_of::<Result<Done, Error>>(), core::mem::size_of::<Result<R, Error>>(), core::mem::size_of::<Error>(), core::mem::size_of::<Action>(), core::mem::size_of::<Option<Extra>>());
        return;
    }
    let st = Box::leak(Box::new(State { inner: Inner { v: Vec::new(), pad: [0; 245] }, blocks: Vec::new() }));
    let mut t = qtys::Qty(bb(0));
    let out = clearinghouses::run(bb(st), bb(Vec::new()), bb(&[0; 20]), bb(&None), bb(&None), &mut t);
    bb(out);
    clearinghouses::drain(bb(Vec::new()));
    bb(t.0);
}
