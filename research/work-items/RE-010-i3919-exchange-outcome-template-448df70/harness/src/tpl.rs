use crate::DexError as L1Err;
use node115_base::l1_map::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;

pub const PREFIX: &str = "template:";

pub enum TemplateRole {
    Standalone([String; 2]),
    Question,
    Named(String),
}

#[repr(C)]
pub struct Template {
    pub name: String,
    pub description: String,
    pub keywords: BTreeMap<String, u8>,
    pub pad: u64,
    pub role: TemplateRole,
}

pub struct Map(pub BTreeMap<String, String>);

#[repr(C)]
pub struct Args {
    pub id: String,
    pub vars: Map,
    pub rest: u64,
}

#[repr(C)]
pub struct Built {
    pub a: String,
    pub b: String,
}

#[repr(C)]
pub struct QuestionBuilt {
    pub built: Built,
    pub fallback_desc: String,
    pub fallback_name: String,
    pub named: Vec<Built>,
    pub extra: u64,
}

#[inline(never)]
pub fn check(t: &Template, vars: &Map, x: &u64) -> Result<(), L1Err> {
    if black_box((t, vars, x)).2 == &7 {
        return Err(L1Err::Msg("x"));
    }
    if black_box(false) {
        panic!("opaque");
    }
    Ok(())
}

#[inline(never)]
pub fn build(args: &Args, vars: &Map) -> Built {
    black_box((args, vars));
    if black_box(false) {
        panic!("opaque");
    }
    Built {
        a: String::new(),
        b: String::new(),
    }
}

#[inline(never)]
pub fn expand(s: &str, vars: &Map) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        match after.split_once('}') {
            Some((key, tail)) => match black_box(vars).0.get(key) {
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

#[inline(never)]
pub fn check_new_ids(map: &L1Map<String, Template>, ids: &[&String]) -> Result<(), L1Err> {
    if black_box((map, ids)).1.len() == 999 {
        return Err(L1Err::Msg("x"));
    }
    if black_box(false) {
        panic!("opaque");
    }
    Ok(())
}

#[inline(never)]
pub fn check_keywords(t: &Template) -> Result<(), L1Err> {
    if black_box(t).name.len() == 999 {
        return Err(L1Err::Msg("x"));
    }
    if black_box(false) {
        panic!("opaque");
    }
    Ok(())
}

#[inline(never)]
pub fn named(
    map: &L1Map<String, Template>,
    args: &Args,
    question: &String,
    x: &u64,
) -> Result<Built, L1Err> {
    let t = map.get(&args.id).ok_or(L1Err::Msg("invalid template id"))?;
    match &t.role {
        TemplateRole::Named(p) if p == question => {}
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

/// Clean-room reconstruction of node #115 `0x448df70..0x448e3a5` (`1,077 B`):
/// question outcome template lookup, role/name checks, named-child validation,
/// and question specification assembly.
#[inline(never)]
pub fn question(
    map: &L1Map<String, Template>,
    args: &Args,
    named_args: &[Args],
    x: &u64,
) -> Result<QuestionBuilt, L1Err> {
    let t = map.get(&args.id).ok_or(L1Err::Msg("invalid template id"))?;
    if !matches!(t.role, TemplateRole::Question) {
        return Err(L1Err::Msg("template is not a question template"));
    }
    let vars = &args.vars;
    check(t, vars, x)?;
    let expanded_len = expand(&t.name, vars).len();
    if expanded_len <= 70 {
        let named = named_args
            .iter()
            .map(|a| named(map, a, &args.id, x))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(QuestionBuilt {
            built: build(args, vars),
            fallback_desc: "template fallback".to_string(),
            fallback_name: "other".to_string(),
            named,
            extra: 0,
        })
    } else {
        Err(L1Err::Msg("name too long"))
    }
}

#[inline(always)]
fn side_ok(side: &str, prefix_len: usize) -> bool {
    if side.is_empty() {
        return false;
    }
    let (sum, ovf) = side.len().overflowing_add(prefix_len);
    let n = if ovf {
        side.len().saturating_add(prefix_len)
    } else {
        sum
    };
    n <= 100
}

/// Clean-room reconstruction of node #115 `0x448ec10..0x448ef7b` (`875 B`):
/// outcome template registration check (new-id guard, parent question or
/// standalone side-name validation, keyword check, and `L1Map::insert`).
#[inline(never)]
pub fn register_template(
    map: &mut L1Map<String, Template>,
    id: String,
    template: Template,
) -> Result<(), L1Err> {
    check_new_ids(map, &[&id])?;
    match &template.role {
        TemplateRole::Question => {}
        TemplateRole::Named(parent_id) => {
            let parent = map
                .get(parent_id)
                .ok_or(L1Err::Msg("invalid template id"))?;
            if !matches!(parent.role, TemplateRole::Question) {
                return Err(L1Err::Msg("parent template is not a question template"));
            }
        }
        TemplateRole::Standalone(side_names) => {
            if !side_names.iter().all(|side| side_ok(side, PREFIX.len())) {
                return Err(L1Err::Msg("invalid template side name"));
            }
        }
    }
    check_keywords(&template)?;
    map.insert(id, template);
    Ok(())
}
