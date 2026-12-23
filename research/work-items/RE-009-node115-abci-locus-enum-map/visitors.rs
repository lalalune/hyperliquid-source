//! RE-009. Sparse uaR entries and the Perp/Perp map under Clearinghouse.moh.
//! MIT model adapted from RE-002-node115-elf-root-{enums,maps,groups}.
use root::{Error, Node, Status, Visit};
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

// Only compiled to objects. The Rust tests use their standard allocator.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

macro_rules! word {
    ($module:ident,$name:ident,$visit:literal,$create:literal) => {
        mod $module {
            use super::*;
            #[derive(PartialEq, Eq, PartialOrd, Ord, Debug)]
            #[repr(transparent)]
            pub struct $name(pub u64);
            impl Visit for $name {
                #[unsafe(export_name=$visit)]
                #[inline(never)]
                fn visit(&self, out: &mut Node) -> Status {
                    self.0.visit(out)
                }
                #[unsafe(export_name=$create)]
                #[inline(never)]
                fn children(&self) -> Node {
                    self.0.children()
                }
            }
        }
        use $module::$name;
    };
}
word!(perp, Perp, "perp_visit", "perp_new");
word!(spot, Spot, "spot_visit", "spot_new");
word!(token, Token, "token_visit", "token_new");
word!(pdi, Pdi, "pdi_visit", "pdi_new");
pub enum Item {
    Perp(Perp),
    Spot(Spot),
    Token(Token),
    Pdi(Pdi),
    ActivateDexAbstraction,
    ActivateUnifiedAccount,
    AllBoleTokens,
}
#[inline(never)]
fn pair(out: &mut Node, parts: [(usize, &dyn Visit); 2]) -> Status {
    fields(out, parts)
}
#[inline(always)]
fn fields<const N: usize>(out: &mut Node, parts: [(usize, &dyn Visit); N]) -> Status {
    let Node::Children(slots) = out else {
        return Err(Error::NotChildren);
    };
    for (index, item) in parts {
        let slot = slots.get_mut(index).ok_or(Error::NoSlot)?;
        item.visit(slot.get_or_insert_with(|| item.children()))?;
    }
    Ok(())
}
impl Visit for Item {
    #[unsafe(export_name = "visit_uar")]
    fn visit(&self, out: &mut Node) -> Status {
        match self {
            Self::Perp(x) => {
                let tag = 0u64;
                pair(out, [(0, x), (4, &tag)])
            }
            Self::Spot(x) => {
                let tag = 1u64;
                pair(out, [(1, x), (4, &tag)])
            }
            Self::Token(x) => {
                let tag = 2u64;
                pair(out, [(2, x), (4, &tag)])
            }
            Self::Pdi(x) => {
                let tag = 3u64;
                pair(out, [(3, x), (4, &tag)])
            }
            Self::ActivateDexAbstraction => {
                let tag = 4u64;
                fields(out, [(4, &tag)])
            }
            Self::ActivateUnifiedAccount => {
                let tag = 5u64;
                fields(out, [(4, &tag)])
            }
            Self::AllBoleTokens => {
                let tag = 6u64;
                fields(out, [(4, &tag)])
            }
        }
    }
    #[unsafe(export_name = "empty_uar")]
    fn children(&self) -> Node {
        Node::Children((0..5).map(|_| None).collect())
    }
}
#[unsafe(no_mangle)]
pub fn erase_uar(item: &Item) -> &dyn Visit {
    item
}

pub enum Map<K, V> {
    Row(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

enum Iter<'a, K, V> {
    Row(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Row(i) => i.next().map(|(k, v)| (k, v)),
            Iter::Tree(i) => i.next(),
        }
    }
}

impl<K, V> Map<K, V> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Map::Row(r) => r.len(),
            Map::Tree(t) => t.len(),
        }
    }
    #[inline]
    fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Map::Row(r) => Iter::Row(r.iter()),
            Map::Tree(t) => Iter::Tree(t.iter()),
        }
    }
}

#[inline(never)]
fn group(out: &mut Node, parts: [&[&dyn Visit]; 3]) -> Status {
    let Node::Children(slots) = out else {
        return Err(Error::NotChildren);
    };
    let slots: &mut [Option<Node>; 3] = slots
        .as_mut_slice()
        .try_into()
        .map_err(|_| Error::ChildCount)?;
    for (part, slot) in parts.into_iter().zip(slots) {
        for item in part {
            item.visit(slot.get_or_insert_with(|| item.children()))?;
        }
    }
    Ok(())
}

pub type Pairs = Map<Perp, Perp>;
impl Visit for Pairs {
    #[unsafe(export_name = "visit_map")]
    fn visit(&self, out: &mut Node) -> Status {
        let len = self.len();
        let mut keys: Vec<&dyn Visit> = Vec::with_capacity(len);
        let mut values: Vec<&dyn Visit> = Vec::with_capacity(len);
        for (k, v) in self.iter() {
            keys.push(k);
            values.push(v);
        }
        group(out, [&keys, &values, &[&(len as u64)]])
    }
    #[unsafe(export_name = "empty_map")]
    fn children(&self) -> Node {
        Node::Children((0..3).map(|_| None).collect())
    }
}

#[unsafe(no_mangle)]
pub fn erase_map(item: &Pairs) -> &dyn Visit {
    item
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box([erase_map as *const (), erase_uar as *const ()]);
}

#[cfg(test)]
mod tests;
