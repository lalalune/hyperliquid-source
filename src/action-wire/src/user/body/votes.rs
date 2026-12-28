//! VoteGlobalAction at the client body boundary, before either writer.
//! See RE-010-i3912-vote-body-order-115. Keep the comparison with canonical
//! bytes in GlobalVote::decode separate from these input conversions.
use super::{ContainerMode, Head, Pack, DEPTH};
use crate::user::{
    named::{Decode, Reader},
    nested::{
        global::{GlobalVote as Vote, PpG, ScalarKey, Setting, UpperBb, UpperPp, UpperTt},
        outcome::{OutcomeOperation as Operation, ValidatorL1Vote},
    },
    VoteGlobalSelector,
};

pub(super) fn read<'a>(bytes: &'a [u8], r: &mut Reader<'a>) -> Option<Vote<'a>> {
    let selector = VoteGlobalSelector::parse(r)?;
    let payload = r.remaining();
    let mut vote = match selector.names().0 {
        "TT" => {
            let mut p = Pack(payload);
            let tt = settings(&mut p)?;
            if !p.0.is_empty() {
                return None;
            }
            Vote::TT(tt)
        }
        "c" | "h" | "j" | "n" | "p" | "r" | "s" | "u" | "v" | "w" | "ww" | "xx" | "BB" | "LL"
        | "WW" | "YY" | "ggg" | "iii" | "ppp" => [ContainerMode::Map, ContainerMode::Array]
            .into_iter()
            .find_map(|input| {
                let mut r = Reader::body(payload, None);
                r.mode = input;
                r.vote_maps = true;
                let vote = Vote::read_payload(&mut r, selector)?;
                r.done().then_some(vote)
            })?,
        _ => Vote::decode(bytes)?,
    };
    match &mut vote {
        // These slots can contain zero in synthetic native writer inputs.
        // 0x38d96c0 refuses zero before either writer sees the vote.
        Vote::o(0) | Vote::bb(0) | Vote::jj(0) | Vote::ooo(0) => return None,
        Vote::g(table) if table.margin_tiers.iter().any(|t| t.max_leverage == 0) => return None,
        Vote::J(request) if request.margin_table_id == 0 => return None,
        Vote::gg(v) if v.s == 0 => return None,
        Vote::tt(v) if v.r == 0 => return None,
        Vote::PP(UpperPp::G(PpG::E(v))) if v.n == 0 => return None,
        Vote::c(v) => unique(v)?,
        Vote::h(v) => {
            if v.iter().any(|(_, n)| *n == 0) {
                return None;
            }
            unique(v)?;
        }
        Vote::j(v) => unique(v)?,
        Vote::l(v) => {
            v.sort_unstable();
            v.dedup();
        }
        Vote::n(v) | Vote::p(v) => unique(v)?,
        Vote::r(v) => unique(v)?,
        Vote::s(v) | Vote::WW(v) => unique(v)?,
        Vote::u(v) | Vote::v(v) | Vote::w(v) => unique(v)?,
        Vote::ww(v) | Vote::xx(v) => unique(v)?,
        Vote::BB(UpperBb::I(v)) => unique(v)?,
        Vote::LL(op) | Vote::YY(Some(ValidatorL1Vote::O(op))) => outcome(op)?,
        Vote::ggg(v) | Vote::iii(v) | Vote::ppp(v) => unique(v)?,
        _ => {}
    }
    Some(vote)
}

fn unique<K: Ord, V>(entries: &mut [(K, V)]) -> Option<()> {
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    entries.windows(2).all(|p| p[0].0 != p[1].0).then_some(())
}

fn outcome(op: &mut Operation<'_>) -> Option<()> {
    match op {
        Operation::SettleQuestion2(q) => {
            let v = &mut q.outcome_settlements;
            v.sort_unstable_by_key(|s| {
                (
                    s.outcome,
                    s.settle_fraction,
                    s.details,
                    s.name_and_description,
                    s.side_names,
                )
            });
            v.dedup();
        }
        Operation::RegisterTemplate(t) => unique(&mut t.keyword_to_hint)?,
        Operation::RegisterTemplateGroup(g) => {
            unique(&mut g.question_template.keyword_to_hint)?;
            for t in &mut g.named_outcome_templates {
                unique(&mut t.keyword_to_hint)?;
            }
        }
        Operation::RegisterStandaloneOutcomeFromTemplate(t) => unique(&mut t.keyword_to_value)?,
        Operation::RegisterQuestionFromTemplate(q) => {
            unique(&mut q.question_template_instance.keyword_to_value)?;
            for t in &mut q.named_outcome_template_instances {
                unique(&mut t.keyword_to_value)?;
            }
        }
        Operation::RegisterAndAssociateNamedOutcomeFromTemplate(q) => {
            unique(&mut q.named_outcome_template_instance.keyword_to_value)?
        }
        _ => {}
    }
    Some(())
}

// TT accepts a missing final s, while Setting arrays require all five slots.
// Maps of settings can omit any slot but deny unknown fields.
fn fields<'a, const N: usize>(
    p: &mut Pack<'a>,
    names: [&str; N],
    minimum: usize,
    allow_unknown: bool,
) -> Option<[Option<&'a [u8]>; N]> {
    let mut slots = [None; N];
    let (count, map) = match p.head()? {
        Head::Array(n) if (minimum..=N).contains(&n) => (n, false),
        Head::Map(n) => (n, true),
        _ => return None,
    };
    for i in 0..count {
        let index = if map { p.field(&names)? } else { Some(i) };
        let bytes = p.0;
        p.skip(DEPTH - 2)?;
        match index {
            Some(j) if slots[j].is_none() => slots[j] = Some(&bytes[..bytes.len() - p.0.len()]),
            None if allow_unknown => (),
            _ => return None,
        }
    }
    Some(slots)
}

fn value<'a, T: Decode<'a>>(bytes: &'a [u8]) -> Option<T> {
    let mut r = Reader::body(bytes, None);
    let v = T::read(&mut r)?;
    r.done().then_some(v)
}

fn setting<'a>(p: &mut Pack<'a>) -> Option<Setting<'a>> {
    let [m, n, r, k, c] = fields(p, ["m", "n", "r", "k", "c"], 5, false)?;
    Some(Setting {
        m: value(m.unwrap_or(&[0xc0]))?,
        n: value(n.unwrap_or(&[0xc0]))?,
        r: value(r.unwrap_or(&[0xc0]))?,
        k: value(k.unwrap_or(&[0xc0]))?,
        c: value(c.unwrap_or(&[0xc0]))?,
    })
}

fn entries<'a, K: Decode<'a>>(bytes: &'a [u8]) -> Option<Vec<(K, Setting<'a>)>> {
    let mut p = Pack(bytes);
    let (count, map) = match p.head()? {
        Head::Map(n) => (n, true),
        Head::Array(n) => (n, false),
        _ => return None,
    };
    let mut out = Vec::new();
    for _ in 0..count {
        if !map && !matches!(p.head()?, Head::Array(2)) {
            return None;
        }
        let start = p.0;
        p.skip(DEPTH - 4)?;
        let key = value(&start[..start.len() - p.0.len()])?;
        out.push((key, setting(&mut p)?));
    }
    Some(out)
}

fn settings<'a>(p: &mut Pack<'a>) -> Option<UpperTt<'a>> {
    let [d, o, s] = fields(p, ["d", "o", "s"], 2, true)?;
    let d = setting(&mut Pack(d?))?;
    let mut o = entries(o?)?;
    unique(&mut o)?;
    let mut s = entries(s.unwrap_or(&[0x90]))?;
    // Enum order, not the order of the encoded text.
    s.sort_unstable_by_key(|(key, _)| matches!(key, ScalarKey::NativePx));
    if s.windows(2).any(|p| p[0].0 == p[1].0) {
        return None;
    }
    Some(UpperTt { d, o, s })
}
