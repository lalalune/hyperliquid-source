// RE-007 (exchange): node #115 outcome template ID registration check at 0x448e3b0..0x448e648 (664 B), MIT.
// Sibling of RE-007-node115-outcome-named-template (0x448e650..0x448e890, 8 B later in the same module).

use crate::DexError as L1Err;
use node115_base::l1_map::L1Map;
use std::collections::{BTreeMap, BTreeSet};

#[allow(dead_code)]
#[repr(C)]
pub struct Inner {
    pub s: String,
    pub x: u64,
}

#[allow(dead_code)]
pub enum Parent {
    Root(Inner),
    None,
    Named(String),
}

#[allow(dead_code)]
#[repr(C)]
pub struct Template {
    pub name: String,
    pub pad: [u64; 7],
    pub parent: Parent,
    pub tail: [u64; 2],
}

#[allow(dead_code)]
#[repr(C)]
pub struct Args {
    pub id: String,
    pub vars: Map,
    pub rest: [u64; 4],
}

#[allow(dead_code)]
pub struct Built(pub [u64; 6]);

#[inline(never)]
pub fn check(t: &Template, vars: &Map, x: &u64) -> Result<(), L1Err> {
    if std::hint::black_box((t, vars, x)).2 == &7 {
        return Err(L1Err::Msg("x"));
    }
    Ok(())
}

#[inline(never)]
pub fn build(args: &Args, vars: &Map) -> Built {
    std::hint::black_box((args, vars));
    Built([1, 2, 3, 4, 5, 6])
}

#[inline(never)]
pub fn named(
    map: &L1Map<String, Template>,
    args: &Args,
    question: &String,
    x: &u64,
) -> Result<Built, L1Err> {
    let t = map.get(&args.id).ok_or(L1Err::Msg("invalid template id"))?;
    match &t.parent {
        Parent::Named(p) if p == question => {}
        _ => {
            return Err(L1Err::Msg(
                "named outcome template does not have the question template as parent",
            ));
        }
    }
    let vars = &args.vars;
    check(t, vars, x)?;
    if expand(&t.name, vars).len() <= 25 {
        Ok(build(args, vars))
    } else {
        Err(L1Err::Msg("name too long"))
    }
}

pub struct Map(pub BTreeMap<String, String>);

impl Map {
    #[inline(never)]
    pub fn get(&self, k: &str) -> Option<&String> {
        std::hint::black_box(self).0.get(k)
    }
}

#[inline]
fn sat_add(a: usize, b: usize) -> usize {
    let (sum, overflowed) = a.overflowing_add(b);
    if overflowed {
        a.saturating_add(b)
    } else {
        sum
    }
}

/// Target FDE `0x448e3b0..0x448e648` (664 B): reject any new template ID that already
/// exists in `map` or duplicates an earlier ID in `ids`, then enforce the 10,000 total cap.
#[inline(never)]
pub(crate) fn check_new_ids(map: &L1Map<String, Template>, ids: &[&String]) -> Result<(), L1Err> {
    let mut seen: BTreeSet<&String> = BTreeSet::new();
    for &id in ids {
        if l1_map_ext::contains_key(map, id) || !seen.insert(id) {
            return Err(L1Err::Msg("template already registered"));
        }
    }
    if sat_add(seen.len(), map.len()) > 10_000 {
        return Err(L1Err::Msg("limit exceeded"));
    }
    Ok(())
}

/// Build device matching the two observed direct callers of `0x448e3b0`
/// (`0x448dac6` multi-ID group registration and `0x448ec45` single-ID registration).
#[inline(never)]
pub fn call_checks(
    map: &L1Map<String, Template>,
    ids: &[&String],
    one: &String,
) -> Result<(), L1Err> {
    check_new_ids(map, ids)?;
    check_new_ids(map, &[one])?;
    Ok(())
}

#[inline(never)]
pub fn expand(s: &str, vars: &Map) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        match after.split_once('}') {
            Some((key, tail)) => match vars.get(key) {
                Some(v) => {
                    out.push_str(v);
                    rest = tail;
                }
                None => {
                    out.push('{');
                    rest = after;
                }
            },
            None => {
                out.push('{');
                out.push_str(after);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}
