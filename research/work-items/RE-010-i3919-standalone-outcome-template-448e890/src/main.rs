// MIT. Inferred types for the standalone outcome-template path.
use std::collections::VecDeque;
use std::num::NonZeroU64;

#[cfg(not(test))]
mod allocator;
#[cfg(test)]
mod tests;

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Opaque([u128; 6]) = 0,
    Message(&'static str) = 0x191,
    Last = 0x1a1,
}

// The real error has owning variants. Keep the eager ok_or destructor
// observable even though the message variant itself only borrows data.
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}

type Pair = [String; 2];
type Variables = VecDeque<(String, String)>;
type Check = Result<(), Error>;
type Outcome = (Pair, Pair, Option<NonZeroU64>);

pub enum Kind {
    Standalone(Pair),
    Question,
    Named,
}

#[repr(C)]
pub struct Template {
    name: String,
    reserved: [u64; 3],
    keywords: Variables,
    kind: Kind,
}

#[repr(C)]
pub struct Instance {
    id: String,
    vars: Variables,
}

pub enum Registry<'a> {
    Small(VecDeque<(String, Template)>),
    Tree(Option<(&'a Leaf, usize)>, usize),
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Template>() == 128);
    assert!(offset_of!(Template, kind) == 80);
    assert!(offset_of!(Instance, vars) == 24);
    assert!(size_of::<(String, Template)>() == 152);
    assert!(size_of::<Check>() == 112);
    assert!(size_of::<Result<Outcome, Error>>() == 112);
    assert!(align_of::<Error>() == 16);
};

#[no_mangle]
pub fn resolve(map: &Registry<'_>, instance: &Instance, context: &u64) -> Result<Outcome, Error> {
    let template = match map {
        Registry::Small(rows) => search(rows, &instance.id)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|row| &row.1),
        Registry::Tree(root, _) => root.and_then(|(node, height)| {
            match tree(node, height, &instance.id) {
                // SAFETY: tree constructs Found only for a live element
                // of this same immutably borrowed slice.
                Hit::Found(values, i) => Some(unsafe { values.get_unchecked(i) }),
                Hit::Miss { .. } => None,
            }
        }),
    }
    .ok_or(Error::Message("invalid template id"))?;

    let Kind::Standalone(sides) = &template.kind else {
        return Err(Error::Message(
            "template is not a standalone outcome template",
        ));
    };
    validate(template, &instance.vars, context)?;
    check_names(0, sides, &template.name, &instance.vars)?;

    // A separate initialization preserves the side pair's stack lifetime
    // through the fallible build call and its cleanup landing pad.
    let names;
    names = prefixed(sides);
    Ok((build(&instance.id, &instance.vars), names, None))
}

#[inline]
fn prefixed(sides: &Pair) -> Pair {
    const PREFIX: &str = "template:";
    [
        format!("{}{}", PREFIX, &sides[0]),
        format!("{}{}", PREFIX, {
            #[cfg(test)]
            tests::before_second();
            &sides[1]
        }),
    ]
}

// Callee models. Only resolve is compared to the node.
#[inline(never)]
#[no_mangle]
fn search(rows: &VecDeque<(String, Template)>, id: &String) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(id))
}

pub struct Leaf {
    keys: Vec<String>,
    values: Vec<Template>,
}

#[repr(u32)]
enum Hit<'a> {
    Found(&'a [Template], usize),
    Miss { _height: usize },
}

#[inline(never)]
#[no_mangle]
fn tree<'a>(leaf: &'a Leaf, height: usize, id: &String) -> Hit<'a> {
    match leaf.keys.binary_search(id) {
        Ok(i) if i < leaf.values.len() => Hit::Found(&leaf.values, i),
        _ => Hit::Miss { _height: height },
    }
}

#[inline(never)]
#[no_mangle]
fn validate(template: &Template, vars: &Variables, context: &u64) -> Check {
    // Only the count check is modeled. The context belongs to the full validator.
    std::hint::black_box(context);
    if template.keywords.len() != vars.len() {
        return Err(Error::Message("template keywords do not match"));
    }
    Ok(())
}

#[inline(never)]
#[no_mangle]
fn check_names(mode: usize, sides: &Pair, name: &str, vars: &Variables) -> Check {
    std::hint::black_box(mode);
    let expanded_len = |s: &str| {
        let mut text = s.to_owned();
        for (key, value) in vars {
            text = text.replace(&format!("{{{key}}}"), value);
        }
        text.len()
    };
    if expanded_len(name) > 70 {
        return Err(Error::Message("name too long"));
    }
    if sides.iter().any(|s| expanded_len(s) > 10) {
        return Err(Error::Message("side name too long"));
    }
    Ok(())
}

#[inline(never)]
#[no_mangle]
fn build(id: &String, vars: &Variables) -> Pair {
    #[cfg(test)]
    if tests::fail_build() {
        panic!("build fixture");
    }
    [
        format!("template:{id}"),
        vars.iter()
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join("|"),
    ]
}

fn main() {}
