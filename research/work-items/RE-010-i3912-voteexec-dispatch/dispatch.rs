//! VoteGlobal selection and an ordered projection of the writes in three
//! node #115 apply bodies. External effects are requests, never host pointers.
use action_wire::user::nested::global::{GlobalVote as V, UpperBb, UpperJj, VoteFff, VoteKkk};
use action_wire::user::VoteGlobalSelector;

use action_wire::Address;

const BB: u8 = 75;
const DD: u8 = 77;
const KKK: u8 = 104;
const MMM: u8 = 106;
const NICHE: u64 = 1 << 63;
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub outer: u8,
    pub inner: Option<u8>,
}

/// The native branches assume a valid Rust enum. Bound both indices before
/// exposing them. In particular word 97 would request DD child 95.
pub fn from_words(word: u64, payload: u64) -> Option<Route> {
    let outer = if word < 20 {
        DD
    } else if word <= 133 {
        (word - 20) as u8
    } else {
        return None;
    };
    let inner = match outer {
        DD if word < 20 => Some(word.checked_sub(2).unwrap_or(1) as u8),
        BB if payload <= NICHE => Some(2),
        BB if payload <= NICHE + 6 => Some((payload - NICHE - 1) as u8),
        KKK | MMM if payload < 4 => Some(payload as u8),
        DD | BB | KKK | MMM => return None,
        _ => None,
    };
    Some(Route { outer, inner })
}

/// An independent selector from the public wire codec. Only the DD child is
/// directly exposed by VoteGlobalSelector. Three other arms switch again.
pub fn route(vote: &V<'_>) -> Route {
    let selected: VoteGlobalSelector = vote.selector();
    let inner = match vote {
        V::BB(child) => Some(match child {
            UpperBb::LowerL(_) => 0,
            UpperBb::UpperL(_) => 1,
            UpperBb::I(_) => 2,
            UpperBb::D => 3,
            UpperBb::B => 4,
            UpperBb::O(_) => 5,
        }),
        V::kkk(child) | V::mmm(child) => Some(match child {
            VoteKkk::E => 0,
            VoteKkk::N => 1,
            VoteKkk::T => 2,
            VoteKkk::M(_) => 3,
        }),
        _ => selected.child(),
    };
    Route {
        outer: selected.index(),
        inner,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Compact,
    Wide,
}

impl Layout {
    // Used only for state fields observed on these routes. Offsets in
    // pointed-to tables and the fields up to +0x7bc remain unchanged.
    fn at(self, compact: u16) -> u16 {
        if self == Self::Wide && compact >= 0x7c0 {
            compact + 0xb70
        } else {
            compact
        }
    }
}

#[derive(Default)]
pub struct Inputs<'a> {
    pub chain: u8,
    pub height: u64,
    pub freeze: Option<u64>,
    pub tokens: &'a [&'a str],
    pub special: Option<u64>,
    pub upper_x: u64,
    pub upper_q: Option<u64>,
    pub oo: bool,
    pub clearinghouses: usize,
    pub perp_dexes: usize,
    /// Result of the L1Map membership test for the S vote's address.
    pub contains_s: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Byte(u16, u8),
    Word(u16, u64),
    Clear16(u16),
    /// Repeat the flag store for each row of the vector at this state offset.
    Rows {
        pointer: u16,
        count: u16,
        stride: u16,
        offset: u16,
        value: bool,
    },
    /// The lookup precedes any row-relative write. It can also precede an error.
    LookupZero(u16),
    RowByte(u16, u8),
    RowWord(u16, u64),
    AddressMember {
        at: u16,
        address: Address,
        insert: bool,
    },
    Ipv4Member {
        at: u16,
        address: [u8; 4],
        insert: bool,
    },
    PairMember {
        at: u16,
        key: u8,
        amount: u64,
        insert: bool,
    },
    AddressCall(u16, Address),
    Retain(u16, u16),
    Contains(u16, Address),
    ClearMap(u16),
    RemoveVote(u16),
    Sweep(u8),
    PerpWord(u16, u64),
    Force,
    OverflowEvent(u8),
    ResetOverflow,
    ResetVotes(u16),
    ClockBucket {
        at: u16,
        interval_ms: u64,
    },
    Preset(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Rejected(u16, Option<u64>),
    DivideByZero,
    MissingRow(u16),
    /// The remaining business handler and its result have not been recovered.
    Delegate(Route),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub effects: Vec<Effect>,
    pub result: Result<(), Stop>,
}

fn checked(value: u64) -> Result<u64, Stop> {
    if value >= LIMIT {
        Err(Stop::Rejected(0x154, Some(value)))
    } else {
        Ok(value)
    }
}

/// Apply present fields from left to right. A rejected field keeps earlier writes.
fn update(effects: &mut Vec<Effect>, fields: &[(u16, Option<u64>)]) -> Result<(), Stop> {
    for &(at, value) in fields {
        if let Some(n) = value {
            effects.push(Effect::Word(at, checked(n)?));
        }
    }
    Ok(())
}

fn period(effects: &mut Vec<Effect>, at: u16, seconds: u64) -> Result<(), Stop> {
    let ms = checked(seconds)?.min(172_800) * 1_000;
    let per_year = 31_536_000_000_u64
        .checked_div(ms)
        .ok_or(Stop::DivideByZero)?;
    effects.push(Effect::Word(at, ms));
    effects.push(Effect::Word(at + 8, per_year));
    Ok(())
}

/// The native byte 2 at vote +0x78 skips the final write. The canonical
/// typed wire fixtures currently cover only the two present cases.
pub fn outcome_updates(values: [Option<u64>; 7], den: Option<bool>) -> Transition {
    let mut effects = Vec::new();
    let fields: [_; 7] = std::array::from_fn(|i| (0x258 + 8 * i as u16, values[i]));
    let result = update(&mut effects, &fields);
    if result.is_ok() {
        if let Some(flag) = den {
            effects.push(Effect::Byte(0x2aa, flag.into()));
        }
    }
    Transition { effects, result }
}

/// The ttt arm iterates owned proposals in order and drops a rejected
/// result before advancing. The two payloads come from the preset builder.
pub fn presets<E>(chain: u8, mut apply: impl FnMut(V<'static>) -> Result<(), E>) {
    use action_wire::user::nested::global::{FffC, VoteUu};
    if chain == 3 {
        let _ = apply(V::uu(VoteUu {
            d: Some("io"),
            m: 50_000,
        }));
        let _ = apply(V::fff(VoteFff::C(FffC {
            i: 150_000_000_000_000,
            a: 300_000_000_000_000,
        })));
    }
}

pub fn project(vote: &V<'_>, layout: Layout, input: &Inputs<'_>) -> Transition {
    let mut effects = Vec::new();
    let result = apply(vote, layout, input, &mut effects);
    Transition { effects, result }
}

fn apply(
    vote: &V<'_>,
    layout: Layout,
    input: &Inputs<'_>,
    out: &mut Vec<Effect>,
) -> Result<(), Stop> {
    use Effect::*;
    use Stop::Rejected;
    let at = |offset| layout.at(offset);
    let lookup = |out: &mut Vec<Effect>, offset, count| {
        out.push(LookupZero(at(offset)));
        if count == 0 {
            Err(Stop::MissingRow(at(offset)))
        } else {
            Ok(())
        }
    };
    match vote {
        V::A((address, insert))
        | V::C((address, insert))
        | V::D((address, insert))
        | V::Z((address, insert))
        | V::M((address, insert)) => {
            let offset = match vote {
                V::A(_) => 0xb78,
                V::C(_) => 0x41e8,
                V::D(_) => 0x930,
                V::Z(_) => 0x1098,
                _ => 0x1078,
            };
            out.push(AddressMember {
                at: at(offset),
                address: *address,
                insert: *insert,
            });
            if *insert && matches!(vote, V::M(_)) {
                out.push(AddressCall(at(0x968), *address));
                out.push(AddressCall(0x3f0, *address));
            }
        }
        V::hh(v) => {
            // Only the 21 fixed 20-byte keys 0x0800 through 0x0814.
            if v.a[..18] == [0; 18] && v.a[18] == 8 && v.a[19] <= 20 {
                out.push(AddressMember {
                    at: at(0x4250),
                    address: v.a,
                    insert: !v.e,
                });
            }
        }
        V::aa((address, insert)) => out.push(Ipv4Member {
            at: at(0x10b0),
            address: address.octets(),
            insert: *insert,
        }),
        V::yy(v) => out.push(PairMember {
            at: at(0x37a0),
            key: v.v,
            amount: checked(v.a)?,
            insert: !v.e,
        }),
        V::P(()) => {
            out.push(Retain(at(0xf08), at(0xf70)));
            out.push(ClearMap(at(0xe38)));
            out.push(ClearMap(at(0xf30)));
        }
        V::S(v) => {
            out.push(Contains(at(0xf70), v.s));
            if !input.contains_s {
                out.push(AddressMember {
                    at: at(0xf08),
                    address: v.s,
                    insert: false,
                });
            }
        }
        V::YY(None) => out.push(ResetVotes(at(0x4058))),
        V::YY(Some(_)) => out.push(RemoveVote(at(0x4058))),
        V::e(n) => {
            lookup(out, 0x3ac0, input.perp_dexes)?;
            lookup(out, 0x7c0, input.clearinghouses)?;
            if checked(*n)? < 6_000_000_000 {
                return Err(Rejected(0x3f, None));
            }
            out.push(PerpWord(0x160, *n));
        }
        V::y(v) => out.push(Byte(at(0x42ac), (*v).into())),
        V::E(v) => out.push(Byte(0x3e8, (*v).into())),
        V::ee(v) => out.push(Byte(at(0x42ad), (*v).into())),
        V::ii(v) => out.push(Byte(at(0x37d9), (*v).into())),
        V::zz(v) => out.push(Byte(at(0xb98), (*v).into())),
        V::AA(v) => out.push(Byte(at(0x42ae), (*v).into())),
        V::CC(v) => out.push(Byte(at(0x42af), (*v).into())),
        V::KK(v) => out.push(Byte(0x2a8, (*v).into())),
        V::VV(v) => out.push(Byte(0x2a9, (*v).into())),
        V::jjj(v) => out.push(Byte(at(0x39fc), (*v).into())),
        V::rrr(v) => out.push(Byte(at(0xa72), (*v).into())),
        V::sss(v) => out.push(Byte(at(0x37db), (*v).into())),
        V::b(0) => return Err(Rejected(0xa1, None)),
        V::b(v) => out.push(Word(at(0x948), checked(*v)?)),
        V::o(v) => out.push(Word(at(0x3f58), checked(*v)?)),
        V::kk(v) => out.push(Word(0x780, checked(*v)?)),
        V::RR(v) => out.push(Word(at(0x4270), checked(*v)?)),
        V::mm(v) => {
            if input.chain == 3 {
                return Err(Rejected(0x91, None));
            }
            if !(100..=300_000).contains(&checked(*v)?) {
                return Err(Rejected(0x151, None));
            }
            out.push(Word(at(0x4128), *v));
        }
        V::Q(v) | V::nnn(v) => {
            let nnn = matches!(vote, V::nnn(_));
            let offset = at(if nnn { 0x2fc0 } else { 0xd88 });
            if let Some(value) = v {
                if *value >= LIMIT {
                    return Err(Rejected(0x154, Some(if nnn { 1 } else { *value })));
                }
            }
            out.push(Word(offset, v.is_some().into()));
            if let Some(value) = v {
                out.push(Word(offset + 8, *value));
            }
        }
        V::N(v) => update(
            out,
            &[
                (at(0xdf8), v.s.map(|n| n.get())),
                (at(0xf00), v.j.map(|n| n.get())),
            ],
        )?,
        V::W(token) => {
            let name = input
                .tokens
                .get(*token as usize)
                .ok_or(Rejected(0xfa, Some(*token)))?;
            if input.special.is_none() && *name == "HYPE" {
                out.push(Word(0x80, 1));
                out.push(Word(0x88, *token));
            }
        }
        V::Y(v) => {
            if input.upper_x != 0 && input.upper_q.is_some() {
                out.push(Byte(at(0x10e4), (*v).into()));
            }
        }
        V::bb(v) => period(out, at(0x1030), *v)?,
        V::gg(v) => period(out, at(if v.i { 0x3720 } else { 0x3370 }), v.s)?,
        V::ooo(v) => {
            if 10_000u64
                .checked_rem(checked(*v)?)
                .ok_or(Stop::DivideByZero)?
                != 0
            {
                return Err(Rejected(0x155, None));
            }
            out.push(Word(at(0x39c8), *v));
        }
        V::pp(v) => out.push(Rows {
            pointer: at(0x7c8),
            count: at(0x7d0),
            stride: 0x510,
            offset: 0x140,
            value: *v,
        }),
        V::UU(v) => {
            let result = outcome_updates(
                [v.mti, v.mdo, v.mdod, v.mnd, v.mao, v.mnao, v.mnaq],
                Some(v.den),
            );
            out.extend(result.effects);
            return result.result;
        }
        V::fff(VoteFff::B) => out.push(Word(at(0xba0), 0)),
        V::fff(VoteFff::C(c)) => {
            if checked(c.i)? > checked(c.a)? {
                return Err(Rejected(0x155, None));
            }
            out.push(Word(at(0xba0), 1));
            out.push(Word(at(0xba8), c.i));
            out.push(Word(at(0xbb0), c.a));
        }
        V::qqq(None) => out.push(Word(0x660, 0)),
        V::qqq(Some(c)) => {
            checked(c.n)?;
            checked(c.m.get())?;
            out.push(Word(0x660, c.m.get()));
            out.push(Word(0x668, c.n));
        }
        V::kkk(VoteKkk::T) => {
            out.push(Byte(at(0x39fd), 0));
            out.push(Sweep(KKK));
        }
        V::mmm(VoteKkk::T) => {
            out.push(Byte(at(0xa71), 0));
            out.push(Sweep(MMM));
        }
        V::kkk(VoteKkk::E) => out.push(Byte(at(0x39fd), 1)),
        V::kkk(VoteKkk::N) => out.push(Byte(at(0x39fd), 0)),
        V::kkk(VoteKkk::M(n)) => out.push(Word(at(0x39d0), checked(*n)?)),
        V::mmm(VoteKkk::E) => out.push(Byte(at(0xa71), 1)),
        V::mmm(VoteKkk::N) => out.push(Byte(at(0xa71), 0)),
        V::mmm(VoteKkk::M(n)) => out.push(Word(at(0xa60), checked(*n)?)),
        V::DD_e(v) => out.push(Byte(0x7bc, (*v).into())),
        V::DD_P(v) => out.push(Byte(0x7ba, (*v).into())),
        V::DD_Ps(v) => out.push(Byte(0x7bb, (*v).into())),
        V::DD_mu(v) => out.push(Byte(0x6f0, (*v).into())),
        V::DD_dp(v) => out.push(Byte(0x7b8, (*v).into())),
        V::DD_du(v) => out.push(Byte(0x7b9, (*v).into())),
        V::DD_pmv(n) => out.push(Word(0x790, checked(*n)?)),
        V::DD_pma(n) => out.push(Word(0x798, checked(*n)?)),
        V::DD_pmu(n) => out.push(Word(0x788, checked(*n)?)),
        V::DD_mbs(n) => out.push(Word(0x7b0, checked(*n)?)),
        V::DD_rl(v) => update(
            out,
            &[
                (0x730, v.pmdl),
                (0x740, v.pmln),
                (0x738, v.pmbm.map(|x| x.get())),
                (0x750, v.ubgln),
                (0x748, v.ubglm.map(|x| x.get())),
                (0x760, v.ubuln),
                (0x758, v.ubulm.map(|x| x.get())),
            ],
        )?,
        V::BB(UpperBb::B) => {
            out.push(Clear16(at(0x37c8)));
            out.push(Clear16(at(0x37b8)));
        }
        V::BB(UpperBb::O(v)) => out.push(Byte(at(0xd84), (*v).into())),
        V::BB(UpperBb::UpperL(v)) => {
            out.push(Byte(at(0x37da), (*v).into()));
            if *v {
                out.push(OverflowEvent(3));
            } else {
                out.push(Byte(at(0xd84), 0));
            }
        }
        V::G(n) => {
            checked(*n)?;
            if let Some(old) = input.freeze {
                if *n >= old {
                    return Err(Rejected(0x77, Some(old)));
                }
            }
            if !(input.height..=input.height.saturating_add(50_000)).contains(n) {
                return Err(Rejected(0x76, Some(*n)));
            }
            out.push(Word(at(0x10e8), 1));
            out.push(Word(at(0x10f0), *n));
        }
        V::vv(v) => out.push(if *v { OverflowEvent(0) } else { ResetOverflow }),
        V::oo(v) => {
            if *v != input.oo {
                out.push(Byte(at(0x4098), (*v).into()));
                out.push(ResetVotes(at(0x4058)));
            }
        }
        V::JJ(mode) => {
            out.push(Force);
            let b = match mode {
                UpperJj::Disabled => 0,
                UpperJj::ReduceOnly => 1,
                UpperJj::Enabled => 2,
            };
            out.push(Byte(at(0xb99), b));
        }
        V::X(v) => {
            checked(*v)?;
            if input.special.is_some() {
                out.push(Force);
                out.push(Word(at(0x1090), *v));
            }
        }
        V::cc(v) => {
            if !(1..=172_800).contains(&checked(*v)?) {
                return Err(Rejected(0x153, None));
            }
            out.push(ClockBucket {
                at: at(0x1050),
                interval_ms: *v * 1_000,
            });
        }
        V::k(v) => {
            lookup(out, 0x7c0, input.clearinghouses)?;
            out.push(RowByte(0x508, (*v).into()));
        }
        V::jj(v) => {
            if *v > 50 {
                return Err(Rejected(0x42, Some((*v).into())));
            }
            lookup(out, 0x7c0, input.clearinghouses)?;
            out.push(RowByte(0x509, *v));
        }
        V::m(v) => {
            lookup(out, 0x7c0, input.clearinghouses)?;
            let upper = if input.chain == 3 {
                1_000_000_000_000
            } else {
                5_000_000_000_000
            };
            if checked(*v)? > upper {
                return Err(Rejected(0x40, None));
            }
            out.push(RowWord(0x4b8, *v));
        }
        V::q(v) => {
            checked(*v)?;
            lookup(out, 0x7c0, input.clearinghouses)?;
            out.push(RowWord(0x4c0, *v));
        }
        V::ttt(()) => presets(input.chain, |child| {
            out.push(Preset(child.selector().index() + 20));
            Ok::<_, ()>(())
        }),
        _ => return Err(Stop::Delegate(route(vote))),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::user::nested::global::{DdRl, FffC, VoteGg, VoteHh, VoteN, VoteQqq, VoteS};
    use std::num::NonZeroU64;
    use Effect::*;
    use Stop::*;

    fn run(v: V<'_>) -> Transition {
        project(
            &v,
            Layout::Compact,
            &Inputs {
                clearinghouses: 1,
                perp_dexes: 1,
                ..Inputs::default()
            },
        )
    }

    #[test]
    fn valid_native_routes_and_invalid_indices() {
        use std::collections::BTreeSet;
        let mut routes = BTreeSet::new();
        for word in 0..=133 {
            for payload in (0..=6).chain(NICHE..=NICHE + 6) {
                if let Some(r) = from_words(word, payload) {
                    routes.insert(r);
                }
            }
        }
        assert_eq!(routes.len(), 142);
        for word in [0, 1, 3] {
            assert_eq!(
                from_words(word, 0),
                Some(Route {
                    outer: DD,
                    inner: Some(1)
                })
            );
        }
        for word in [97, 134, u64::MAX] {
            assert_eq!(from_words(word, 0), None);
        }
        assert_eq!(from_words(95, NICHE).unwrap().inner, Some(2));
        assert_eq!(from_words(95, NICHE + 1).unwrap().inner, Some(0));
        assert_eq!(from_words(95, NICHE + 6).unwrap().inner, Some(5));
        assert_eq!(from_words(95, NICHE + 7), None);
        for word in [124, 126] {
            assert_eq!(from_words(word, 4), None);
        }
        assert!(matches!(
            run(V::t(())).result,
            Err(Delegate(Route {
                outer: 18,
                inner: None
            }))
        ));
    }

    #[test]
    fn partial_writes_survive_rejections() {
        let n = run(V::N(VoteN {
            s: NonZeroU64::new(23),
            j: NonZeroU64::new(LIMIT),
        }));
        assert_eq!(n.effects, [Word(0xdf8, 23)]);
        assert_eq!(n.result, Err(Rejected(0x154, Some(LIMIT))));
        let dd = run(V::DD_rl(DdRl {
            pmdl: Some(0),
            pmln: Some(7),
            pmbm: NonZeroU64::new(9),
            ubgln: None,
            ubglm: NonZeroU64::new(LIMIT),
            ubuln: Some(12),
            ubulm: None,
        }));
        assert_eq!(dd.effects, [Word(0x730, 0), Word(0x740, 7), Word(0x738, 9)]);
        assert_eq!(dd.result, n.result);
        for i in 0..7 {
            let mut opts = [Some(1); 7];
            opts[i] = Some(LIMIT);
            let u = outcome_updates(opts, Some(true));
            assert_eq!(u.effects.len(), i);
            assert_eq!(u.result, n.result);
        }
        assert!(outcome_updates([None; 7], None).effects.is_empty());
        assert_eq!(
            outcome_updates([None; 7], Some(false)).effects,
            [Byte(0x2aa, 0)]
        );
    }

    #[test]
    fn option_discriminants_and_check_order() {
        assert_eq!(
            run(V::nnn(Some(LIMIT))).result,
            Err(Rejected(0x154, Some(1)))
        );
        assert_eq!(
            run(V::Q(Some(LIMIT))).result,
            Err(Rejected(0x154, Some(LIMIT)))
        );
        assert_eq!(run(V::Q(None)).effects, [Word(0xd88, 0)]);
        let both = VoteQqq {
            n: LIMIT + 1,
            m: NonZeroU64::new(LIMIT).unwrap(),
        };
        assert_eq!(
            run(V::qqq(Some(both))).result,
            Err(Rejected(0x154, Some(LIMIT + 1)))
        );
        let fff = |i, a| run(V::fff(VoteFff::C(FffC { i, a })));
        assert_eq!(
            fff(LIMIT, LIMIT + 1).result,
            Err(Rejected(0x154, Some(LIMIT)))
        );
        assert_eq!(fff(2, 1).result, Err(Rejected(0x155, None)));
        assert!(fff(2, 1).effects.is_empty());
        assert_eq!(
            fff(2, 2).effects,
            [Word(0xba0, 1), Word(0xba8, 2), Word(0xbb0, 2)]
        );
    }

    #[test]
    fn arithmetic_limits_and_zero_divisors() {
        assert_eq!(run(V::b(0)).result, Err(Rejected(0xa1, None)));
        assert_eq!(run(V::b(LIMIT - 1)).effects, [Word(0x948, LIMIT - 1)]);
        assert_eq!(run(V::b(LIMIT)).result, Err(Rejected(0x154, Some(LIMIT))));
        assert_eq!(run(V::bb(0)).result, Err(DivideByZero));
        assert_eq!(
            run(V::gg(VoteGg { s: 0, i: true })).result,
            Err(DivideByZero)
        );
        assert_eq!(
            run(V::gg(VoteGg {
                s: 172_801,
                i: false
            }))
            .effects,
            [Word(0x3370, 172_800_000), Word(0x3378, 182)]
        );
        assert_eq!(run(V::ooo(0)).result, Err(DivideByZero));
        assert_eq!(run(V::ooo(125)).effects, [Word(0x39c8, 125)]);
        for n in [3, 10_001] {
            assert_eq!(run(V::ooo(n)).result, Err(Rejected(0x155, None)));
        }
        for n in [1, 172_800] {
            assert_eq!(
                run(V::cc(n)).effects,
                [ClockBucket {
                    at: 0x1050,
                    interval_ms: n * 1000
                }]
            );
        }
        for n in [0, 172_801] {
            assert_eq!(run(V::cc(n)).result, Err(Rejected(0x153, None)));
        }
        for n in [99, 300_001] {
            assert_eq!(run(V::mm(n)).result, Err(Rejected(0x151, None)));
        }
        for n in [100, 300_000] {
            assert_eq!(run(V::mm(n)).result, Ok(()));
        }
    }

    #[test]
    fn zero_row_lookup_and_quantity_order() {
        let empty = Inputs::default();
        let apply = |v| project(&v, Layout::Wide, &empty);
        assert_eq!(apply(V::m(LIMIT)).result, Err(MissingRow(0x1330)));
        assert_eq!(apply(V::e(LIMIT)).result, Err(MissingRow(0x4630)));
        assert_eq!(apply(V::q(LIMIT)).result, Err(Rejected(0x154, Some(LIMIT))));
        assert!(apply(V::q(LIMIT)).effects.is_empty());
        assert_eq!(apply(V::jj(51)).result, Err(Rejected(0x42, Some(51))));
        assert_eq!(apply(V::jj(50)).result, Err(MissingRow(0x1330)));
        assert_eq!(run(V::e(5_999_999_999)).result, Err(Rejected(0x3f, None)));
        assert_eq!(
            run(V::e(6_000_000_000)).effects,
            [
                LookupZero(0x3ac0),
                LookupZero(0x7c0),
                PerpWord(0x160, 6_000_000_000)
            ]
        );
        for (chain, limit) in [(3, 1_000_000_000_000), (1, 5_000_000_000_000)] {
            let state = Inputs {
                chain,
                clearinghouses: 1,
                ..Inputs::default()
            };
            let m = |v| project(&V::m(v), Layout::Compact, &state);
            assert_eq!(m(limit).result, Ok(()));
            assert_eq!(m(limit + 1).result, Err(Rejected(0x40, None)));
        }
    }

    #[test]
    fn state_dependent_guards_and_schedule_order() {
        let mut state = Inputs {
            chain: 3,
            height: 45,
            freeze: Some(44),
            ..Inputs::default()
        };
        assert_eq!(
            project(&V::mm(LIMIT), Layout::Compact, &state).result,
            Err(Rejected(0x91, None))
        );
        assert_eq!(
            project(&V::G(44), Layout::Compact, &state).result,
            Err(Rejected(0x77, Some(44)))
        );
        assert_eq!(
            project(&V::G(43), Layout::Compact, &state).result,
            Err(Rejected(0x76, Some(43)))
        );
        state.freeze = None;
        assert_eq!(
            project(&V::G(50_045), Layout::Wide, &state).effects,
            [Word(0x1c58, 1), Word(0x1c60, 50_045)]
        );
        assert_eq!(
            project(&V::G(50_046), Layout::Wide, &state).result,
            Err(Rejected(0x76, Some(50_046)))
        );
        assert!(project(&V::Y(true), Layout::Compact, &state)
            .effects
            .is_empty());
        state.upper_x = 1;
        assert!(project(&V::Y(true), Layout::Compact, &state)
            .effects
            .is_empty());
        state.upper_q = Some(0);
        assert_eq!(
            project(&V::Y(true), Layout::Compact, &state).effects,
            [Byte(0x10e4, 1)]
        );
        state.tokens = &["HYPE2", "HYPE"];
        assert!(project(&V::W(0), Layout::Compact, &state)
            .effects
            .is_empty());
        assert_eq!(
            project(&V::W(1), Layout::Compact, &state).effects,
            [Word(0x80, 1), Word(0x88, 1)]
        );
        state.special = Some(0);
        assert!(project(&V::W(1), Layout::Compact, &state)
            .effects
            .is_empty());
        assert_eq!(
            project(&V::W(2), Layout::Compact, &state).result,
            Err(Rejected(0xfa, Some(2)))
        );
    }

    #[test]
    fn address_filters_and_secondary_effects() {
        for n in 0x7ffu16..=0x815 {
            let mut a = [0; 20];
            a[18..].copy_from_slice(&n.to_be_bytes());
            for e in [false, true] {
                let actions = run(V::hh(VoteHh { a, e })).effects;
                if (0x800..=0x814).contains(&n) {
                    assert_eq!(
                        actions,
                        [AddressMember {
                            at: 0x4250,
                            address: a,
                            insert: !e
                        }]
                    );
                } else {
                    assert!(actions.is_empty());
                }
            }
            a[0] = 1;
            assert!(run(V::hh(VoteHh { a, e: false })).effects.is_empty());
        }
        let address = [8; 20];
        let input = Inputs {
            contains_s: true,
            ..Inputs::default()
        };
        let s = V::S(VoteS { s: address });
        assert_eq!(
            project(&s, Layout::Compact, &input).effects,
            [Contains(0xf70, address)]
        );
        assert_eq!(
            run(s).effects,
            [
                Contains(0xf70, address),
                AddressMember {
                    at: 0xf08,
                    address,
                    insert: false
                }
            ]
        );
        assert_eq!(
            run(V::M((address, false))).effects,
            [AddressMember {
                at: 0x1078,
                address,
                insert: false
            }]
        );
        assert_eq!(
            run(V::M((address, true))).effects,
            [
                AddressMember {
                    at: 0x1078,
                    address,
                    insert: true
                },
                AddressCall(0x968, address),
                AddressCall(0x3f0, address)
            ]
        );
    }

    #[test]
    fn nested_side_effect_order() {
        assert_eq!(
            run(V::kkk(VoteKkk::T)).effects,
            [Byte(0x39fd, 0), Sweep(104)]
        );
        assert_eq!(run(V::mmm(VoteKkk::N)).effects, [Byte(0xa71, 0)]);
        assert_eq!(
            run(V::BB(UpperBb::UpperL(false))).effects,
            [Byte(0x37da, 0), Byte(0xd84, 0)]
        );
        assert_eq!(
            run(V::BB(UpperBb::UpperL(true))).effects,
            [Byte(0x37da, 1), OverflowEvent(3)]
        );
        let mut seen = Vec::new();
        presets(1, |_| -> Result<(), ()> { panic!("empty preset") });
        presets(3, |vote| {
            seen.push(vote);
            Err(())
        });
        assert_eq!(seen.len(), 2);
        assert!(matches!(&seen[0],V::uu(v) if v.d==Some("io") && v.m==50_000));
        assert!(matches!(&seen[1],V::fff(VoteFff::C(v)) if v.i*2==v.a && v.a==300_000_000_000_000));
    }
}
