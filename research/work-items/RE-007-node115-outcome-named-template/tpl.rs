// RE-007 (exchange): node 115 named outcome template check at 0x448e650, MIT.
// check (0x4491d50) and build (0x44917e0) are opaque stand-ins; expand (0x4491460) and Map come from
// RE-007-i3916-outcome-name-templates.
use node115_base::l1_map::L1Map;
use crate::DexError as L1Err;

#[repr(C)]
pub struct Inner {
    pub s: String,
    pub x: u64,
}
pub enum Parent {
    Root(Inner),
    None,
    Named(String),
}
#[repr(C)]
pub struct Template {
    pub name: String,
    pub pad: [u64; 7],
    pub parent: Parent,
    pub tail: [u64; 2],
}
#[repr(C)]
pub struct Args {
    pub id: String,
    pub vars: Map,
    pub rest: [u64; 4],
}
pub struct Built(pub [u64; 6]);

#[inline(never)]
pub fn check(t: &Template, vars: &Map, x: &u64) -> Result<(), L1Err> {
    if std::hint::black_box((t, vars, x)).2 == &7 { return Err(L1Err::Msg("x")); }
    Ok(())
}
#[inline(never)]
pub fn build(args: &Args, vars: &Map) -> Built {
    std::hint::black_box((args, vars));
    Built([1, 2, 3, 4, 5, 6])
}

#[inline(never)]
pub fn named(map: &L1Map<String, Template>, args: &Args, question: &String, x: &u64) -> Result<Built, L1Err> {
    let t = map.get(&args.id).ok_or(L1Err::Msg("invalid template id"))?;
    match &t.parent {
        Parent::Named(p) if p == question => {}
        _ => return Err(L1Err::Msg("named outcome template does not have the question template as parent")),
    }
    let vars = &args.vars;
    check(t, vars, x)?;
    if expand(&t.name, vars).len() <= 25 {
        Ok(build(args, vars))
    } else {
        Err(L1Err::Msg("name too long"))
    }
}


// From RE-007-i3916-outcome-name-templates (expand 0x4491460 and its string map stand-in).
use std::collections::BTreeMap;
pub struct Map(pub BTreeMap<String, String>);
impl Map {
    #[inline(never)]
    pub fn get(&self, k: &str) -> Option<&String> {
        std::hint::black_box(self).0.get(k)
    }
}


#[inline(never)]
pub fn expand(s: &str, vars: &Map) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        match after.split_once('}') {
            Some((key, tail)) => match vars.get(key) {
                Some(v) => { out.push_str(v); rest = tail; }
                None => { out.push('{'); rest = after; }
            },
            None => { out.push('{'); out.push_str(after); return out; }
        }
    }
    out.push_str(rest);
    out
}
