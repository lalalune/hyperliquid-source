//! RE-010 harness (MIT): exchange per-user action count without a limit check, node #115 FDE 0x239e4b0.
//! Built next to the probe of its registered sibling 0x239e390 (RE-010-i3919-exchange-user-rate-check),
//! whose code is copied unchanged below; note_unlimited is new. Sibling description:
//! The user entry of an IndexMap<H160, Usage> on the exchange state (map at +0x9b0, RandomState
//! keys at +0x9e8) is fetched with entry().or_insert_with; two foundation PeriodCounters record the
//! current time (+0x60) against two (period, limit) pairs (+0x728..+0x748). If both are over their
//! limit the call fails with error tag 0x186, else it bumps a per-user and a global saturating counter
//! (+0x30 of the entry, +0xaa8 of the state). Ex, Usage and E are layout stand-ins; names are invented.
//! zz_ins and zz_put stand in for the other users of this map in the node, which keep IndexMap::hash
//! and IndexMapCore::entry out of line.
use indexmap::IndexMap;
use node115_base::bucket_guard::period_counter::PeriodCounter;
use node115_base::time::NaiveDateTime;
use std::num::NonZeroU64;
pub type H160 = [u8; 20];
pub struct PanicDrop(pub u64);
impl Drop for PanicDrop {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(&mut self.0); }
}
pub enum E { V0(u128, [u64; 10]), V1(PanicDrop, String, String, Vec<String>), V2([u8; 110]), E003,E004,E005,E006,E007,E008,E009,E010,E011,E012,E013,E014,E015,E016,E017,E018,E019,E020,E021,E022,E023,E024,E025,E026,E027,E028,E029,E030,E031,E032,E033,E034,E035,E036,E037,E038,E039,E040,E041,E042,E043,E044,E045,E046,E047,E048,E049,E050,E051,E052,E053,E054,E055,E056,E057,E058,E059,E060,E061,E062,E063,E064,E065,E066,E067,E068,E069,E070,E071,E072,E073,E074,E075,E076,E077,E078,E079,E080,E081,E082,E083,E084,E085,E086,E087,E088,E089,E090,E091,E092,E093,E094,E095,E096,E097,E098,E099,E100,E101,E102,E103,E104,E105,E106,E107,E108,E109,E110,E111,E112,E113,E114,E115,E116,E117,E118,E119,E120,E121,E122,E123,E124,E125,E126,E127,E128,E129,E130,E131,E132,E133,E134,E135,E136,E137,E138,E139,E140,E141,E142,E143,E144,E145,E146,E147,E148,E149,E150,E151,E152,E153,E154,E155,E156,E157,E158,E159,E160,E161,E162,E163,E164,E165,E166,E167,E168,E169,E170,E171,E172,E173,E174,E175,E176,E177,E178,E179,E180,E181,E182,E183,E184,E185,E186,E187,E188,E189,E190,E191,E192,E193,E194,E195,E196,E197,E198,E199,E200,E201,E202,E203,E204,E205,E206,E207,E208,E209,E210,E211,E212,E213,E214,E215,E216,E217,E218,E219,E220,E221,E222,E223,E224,E225,E226,E227,E228,E229,E230,E231,E232,E233,E234,E235,E236,E237,E238,E239,E240,E241,E242,E243,E244,E245,E246,E247,E248,E249,E250,E251,E252,E253,E254,E255,E256,E257,E258,E259,E260,E261,E262,E263,E264,E265,E266,E267,E268,E269,E270,E271,E272,E273,E274,E275,E276,E277,E278,E279,E280,E281,E282,E283,E284,E285,E286,E287,E288,E289,E290,E291,E292,E293,E294,E295,E296,E297,E298,E299,E300,E301,E302,E303,E304,E305,E306,E307,E308,E309,E310,E311,E312,E313,E314,E315,E316,E317,E318,E319,E320,E321,E322,E323,E324,E325,E326,E327,E328,E329,E330,E331,E332,E333,E334,E335,E336,E337,E338,E339,E340,E341,E342,E343,E344,E345,E346,E347,E348,E349,E350,E351,E352,E353,E354,E355,E356,E357,E358,E359,E360,E361,E362,E363,E364,E365,E366,E367,E368,E369,E370,E371,E372,E373,E374,E375,E376,E377,E378,E379,E380,E381,E382,E383,E384,E385,E386,E387,E388,E389,E390,E391,E392,E393,E394,E395,E396,E397,E398,E399,E400,E401,E402,E403,E404,E405,E406,E407,E408,E409,E410,E411,E412,E413,E414,E415,E416,E417 }
pub struct Usage { pub a: PeriodCounter, pub b: PeriodCounter, pub n: u64 }
impl Usage {
    fn new() -> Self { Usage { a: PeriodCounter { count: 0, last: NaiveDateTime::MIN }, b: PeriodCounter { count: 0, last: NaiveDateTime::MIN }, n: 0 } }
}
#[repr(C)]
pub struct Ex {
    pub p0: [u8; 0x60], pub now: NaiveDateTime, pub p1: [u8; 0x728 - 0x6c],
    pub per_a: NonZeroU64, pub lim_a: u64, pub per_b: NonZeroU64, pub lim_b: u64,
    pub p2: [u8; 0x9b0 - 0x748], pub usage: IndexMap<H160, Usage>, pub p3: [u8; 0xaa8 - 0x9f8], pub total: u64,
}
#[inline(never)]
fn note_action(user: H160, ex: &mut Ex) -> Result<(), E> {
    let now = ex.now;
    let u = ex.usage.entry(user).or_insert_with(Usage::new);
    let (per_a, lim_a, per_b, lim_b) = (ex.per_a, ex.lim_a, ex.per_b, ex.lim_b);
    let a = u.a.record(&now, per_a, lim_a);
    let b = u.b.record(&now, per_b, lim_b);
    if !a && !b {
        return Err(E::E390);
    }
    u.n = u.n.saturating_add(1);
    ex.total = ex.total.saturating_add(1);
    Ok(())
}
#[unsafe(no_mangle)]
pub fn zz_outer(user: &H160, ex: &mut Ex, out: &mut Result<(), E>) { *out = note_action(*user, ex); }
#[unsafe(no_mangle)]
pub fn zz_outer2(user: &H160, ex: &mut Ex) -> bool { note_action(*user, ex).is_ok() }
#[unsafe(no_mangle)]
pub fn zz_drop1(e: E) { drop(e) }
#[unsafe(no_mangle)]
pub fn zz_ins(user: &H160, ex: &mut Ex) -> u64 { let u = ex.usage.entry(*user).or_insert_with(Usage::new); u.n += 2; u.n }
#[unsafe(no_mangle)]
pub fn zz_put(user: &H160, ex: &mut Ex) { ex.usage.insert(*user, Usage::new()); }

/// Count one action of a user that has no rate limit: global counter first, then the user's entry.
#[inline(never)]
fn note_unlimited(user: H160, ex: &mut Ex) {
    ex.total = ex.total.saturating_add(1);
    let u = ex.usage.entry(user).or_insert_with(Usage::new);
    u.n = u.n.saturating_add(1);
}
#[unsafe(no_mangle)]
pub fn zz_outer3(user: &H160, ex: &mut Ex) { note_unlimited(*user, ex) }

pub fn exercise_all(b: &[u8]) {
    use std::hint::black_box;
    let (u, e, o) = black_box((core::ptr::null::<H160>(), core::ptr::null_mut::<Ex>(), core::ptr::null_mut::<Result<(), E>>()));
    if b.len() == 7 {
        // Never taken; keeps every entry point reachable from main.
        unsafe { zz_outer(&*u, &mut *e, &mut *o); zz_outer2(&*u, &mut *e); zz_ins(&*u, &mut *e); zz_put(&*u, &mut *e); zz_outer3(&*u, &mut *e); }
    }
}
