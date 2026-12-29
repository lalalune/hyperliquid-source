// MIT. Inferred types for the template registration path.
use std::collections::VecDeque;

#[cfg(not(test))]
mod allocator;
#[cfg(test)]
mod tests;

pub use errors::Error;
mod errors {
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
            #[cfg(test)]
            super::tests::at(super::tests::Fault::ErrorDrop);
            std::hint::black_box(self);
        }
    }
}

type Pair = [String; 2];
type Variables = VecDeque<(String, String)>;
type Check = Result<(), Error>;

pub enum Kind {
    Standalone(Pair),
    Question,
    Named(String),
}

#[repr(C)]
pub struct Template {
    name: String,
    description: String,
    keywords: Variables,
    kind: Kind,
}

pub enum Registry {
    Small(VecDeque<(String, Template)>),
    Tree(Option<(Box<Leaf>, usize)>, usize),
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Template>() == 128);
    assert!(offset_of!(Template, kind) == 80);
    assert!(size_of::<(String, Template)>() == 152);
    assert!(size_of::<Check>() == 112);
    assert!(size_of::<Registry>() == 32);
    assert!(align_of::<Error>() == 16);
};

#[no_mangle]
pub fn register(map: &mut Registry, id: String, template: Template) -> Check {
    check_ids(map, &[&id])?;
    match &template.kind {
        Kind::Standalone(sides) => {
            for side in sides {
                let side = side.as_str();
                if side.is_empty() || prefixed_len(side.len()) > 100 {
                    return Err(Error::Message("invalid template side name"));
                }
            }
        }
        Kind::Question => {}
        Kind::Named(parent_id) => {
            let parent = lookup(map, parent_id).ok_or(Error::Message("invalid template id"))?;

            if !matches!(parent.kind, Kind::Question) {
                return Err(Error::Message("parent template is not a question template"));
            }
        }
    }
    validate(&template)?;
    insert(map, id, template);
    Ok(())
}

#[inline]
fn lookup<'a>(map: &'a Registry, parent_id: &String) -> Option<&'a Template> {
    match map {
        Registry::Small(rows) => search(rows, parent_id)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|row| &row.1),
        Registry::Tree(root, _) => root.as_ref().and_then(|(node, height)| {
            match tree(node, *height, parent_id) {
                // SAFETY: tree constructs Found only for a live element
                // of this same immutably borrowed slice.
                Hit::Found(values, i) => Some(unsafe { values.get_unchecked(i) }),
                Hit::Miss { .. } => None,
            }
        }),
    }
}

use models::*;
mod models {
    use super::*;

    // Callee models. Only register is compared to the node.
    #[inline(never)]
    #[no_mangle]
    pub(super) fn search(rows: &VecDeque<(String, Template)>, id: &String) -> Result<usize, usize> {
        #[cfg(test)]
        {
            tests::at(tests::Fault::Search);
            if tests::bad_index() {
                return Ok(rows.len());
            }
        }
        rows.binary_search_by(|row| row.0.cmp(id))
    }

    #[derive(Default)]
    pub struct Leaf {
        keys: Vec<String>,
        values: Vec<Template>,
    }

    #[repr(u32)]
    pub(super) enum Hit<'a> {
        Found(&'a [Template], usize),
        Miss { _height: usize },
    }

    #[inline(never)]
    #[no_mangle]
    pub(super) fn tree<'a>(leaf: &'a Leaf, height: usize, id: &String) -> Hit<'a> {
        #[cfg(test)]
        tests::at(tests::Fault::Tree);
        match leaf.keys.binary_search(id) {
            Ok(i) if i < leaf.values.len() => Hit::Found(&leaf.values, i),
            _ => Hit::Miss { _height: height },
        }
    }

    #[inline(never)]
    #[no_mangle]
    pub(super) fn check_ids(map: &Registry, ids: &[&String]) -> Check {
        #[cfg(test)]
        {
            tests::at(tests::Fault::Check);
            if tests::skip_duplicate_check() {
                return Ok(());
            }
        }
        for id in ids {
            let exists = match map {
                Registry::Small(rows) => search(rows, id).is_ok(),
                Registry::Tree(root, _) => root
                    .as_ref()
                    .is_some_and(|(leaf, _)| leaf.keys.binary_search(id).is_ok()),
            };
            if exists {
                return Err(Error::Message("template already registered"));
            }
        }
        let count = match map {
            Registry::Small(rows) => rows.len(),
            Registry::Tree(_, count) => *count,
        };
        if count.saturating_add(ids.len()) > 10_000 {
            return Err(Error::Message("limit exceeded"));
        }
        Ok(())
    }

    #[inline(never)]
    #[no_mangle]
    pub(super) fn validate(template: &Template) -> Check {
        #[cfg(test)]
        tests::at(tests::Fault::Validate);
        for (keyword, _) in &template.keywords {
            let token = format!("{{{keyword}}}");
            if !template.name.contains(&token)
                && !template.description.contains(&token)
                && !matches!(&template.kind, Kind::Standalone(pair) if pair.iter().any(|s| s.contains(&token)))
            {
                return Err(Error::Message("unused template keyword"));
            }
        }
        Ok(())
    }

    #[inline(never)]
    #[no_mangle]
    pub(super) fn insert(map: &mut Registry, id: String, template: Template) -> Option<Template> {
        match map {
            Registry::Small(rows) => match search(rows, &id) {
                Ok(i) => Some(std::mem::replace(&mut rows[i].1, template)),
                Err(i) => {
                    rows.insert(i, (id, template));
                    None
                }
            },
            Registry::Tree(root, count) => {
                let (leaf, _) = root.get_or_insert_with(|| (Box::default(), 0));
                match leaf.keys.binary_search(&id) {
                    Ok(i) => Some(std::mem::replace(&mut leaf.values[i], template)),
                    Err(i) => {
                        leaf.keys.insert(i, id);
                        leaf.values.insert(i, template);
                        *count += 1;
                        None
                    }
                }
            }
        }
    }
}

// Preserve the observed overflow branch and saturating fallback even
// though a live string cannot reach this boundary.
#[inline]
fn prefixed_len(len: usize) -> usize {
    const PREFIX: usize = "template:".len();
    let (sum, overflow) = len.overflowing_add(PREFIX);
    if overflow {
        len.saturating_add(PREFIX)
    } else {
        sum
    }
}

fn main() {}
