#![feature(linkage)]
// MIT. Independently authored from #115 static instructions; opaque call boundaries.
#![allow(improper_ctypes)]
use std::mem::MaybeUninit;
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct LookupResult {
    pub words: [u64; 14],
}
#[repr(C)]
pub struct Context {
    pub prefix: [u8; 0x188],
    pub rows: Assoc,
    pub gap: [u8; 0x78],
    pub pending: Vec<(String, [usize; 4])>,
}
extern "Rust" {
    fn foreign_contains(needle: &str, haystack: &str) -> bool;
    fn lookup(registry: *const u8, name: &str) -> LookupResult;
    fn foreign_dispose(result: *mut LookupResult);

}
/// Safety: native-like initialized descriptors and readable pending name slices;
/// callees obey the declared contracts. No arbitrary corrupted pointer inputs.
#[no_mangle]
pub unsafe fn collision(name: &str, registry: *const u8, context: &Context) -> bool {
    if contains("spot", name) {
        return true;
    }
    {
        let mut scratch = Work {
            data: lookup(registry, name),
        };
        if scratch.data.words[0] as u16 == 0x1a2 {
            return true;
        }
        let mut owned = scratch.data;
        if owned.words[0] as u16 == 0x1a2 {
            return true;
        }
        dispose(&mut owned);
        scratch.iter = ManuallyDrop::new((project(context), MaybeUninit::uninit()));
        let (it, extra) = &mut *scratch.iter;
        if find_name(it, &name, extra.as_mut_ptr().cast()) {
            return true;
        }
    }
    context.pending.iter().any(|(s, _)| s == name)
}

#[inline(never)]
unsafe fn contains(needle: &str, haystack: &str) -> bool {
    foreign_contains(needle, haystack)
}

#[inline(never)]
unsafe fn dispose(result: *mut LookupResult) {
    foreign_dispose(result)
}

// Adapt the dual iterator from RE-007-node115-dex-registry-identity-batch-7 (MIT).
use std::collections::{btree_map, vec_deque};

type Key = [u32; 5];

#[repr(C)]
pub struct Value {
    name: String,
    rest: [usize; 7],
}

pub enum Rows<'a> {
    Tree(btree_map::Iter<'a, Key, Value>),
    Ring(vec_deque::Iter<'a, (Key, Value)>),
}

impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Key, &'a Value);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(tree) => tree.next(),
            Self::Ring(ring) => ring.next().map(|(k, v)| (k, v)),
        }
    }
}

#[linkage = "weak"]
#[no_mangle]
#[inline(never)]
pub fn find_name(iter: &mut Rows<'_>, name: &&str, _unused: *mut u8) -> bool {
    let wanted = *name;
    iter.any(|(_, v)| v.name == wanted)
}

fn main() {
    std::hint::black_box(<btree_map::Iter<Key, Value> as Iterator>::next as *const ());
    std::hint::black_box(contains as *const ());
    std::hint::black_box(collision as *const ());
}

use std::collections::{BTreeMap, VecDeque};
use std::mem::ManuallyDrop;
pub enum Assoc {
    Ring(VecDeque<(Key, Value)>),
    Tree(BTreeMap<Key, Value>),
}
#[repr(C)]
union Work<'a> {
    data: LookupResult,
    iter: ManuallyDrop<(Rows<'a>, MaybeUninit<[usize; 5]>)>,
}
#[inline(always)]
fn project(context: &Context) -> Rows<'_> {
    match &context.rows {
        Assoc::Tree(tree) => Rows::Tree(tree.iter()),
        Assoc::Ring(ring) => Rows::Ring(ring.iter()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::mem::{offset_of, size_of};

    thread_local! {
        static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    #[no_mangle]
    fn foreign_contains(needle: &str, name: &str) -> bool {
        assert_eq!(needle, "spot");
        EVENTS.with_borrow_mut(|events| events.push("contains"));
        name.contains(needle)
    }

    fn result(tag: u16) -> LookupResult {
        let mut words = [0x1234_5678_90ab_cdef; 14];
        words[0] = (words[0] & !0xffff) | u64::from(tag);
        LookupResult { words }
    }

    #[no_mangle]
    unsafe fn lookup(registry: *const u8, _: &str) -> LookupResult {
        EVENTS.with_borrow_mut(|events| events.push("lookup"));
        result(*registry.cast::<u16>())
    }

    #[no_mangle]
    unsafe fn foreign_dispose(ptr: *mut LookupResult) {
        let tag = (*ptr).words[0] as u16;
        assert_ne!(tag, 0x1a2);
        assert_eq!((*ptr).words, result(tag).words);
        EVENTS.with_borrow_mut(|events| events.push("dispose"));
    }

    fn check(ctx: &Context, name: &str, tag: u16, expected: bool) {
        EVENTS.with_borrow_mut(Vec::clear);
        let hit = unsafe { collision(name, std::ptr::from_ref(&tag).cast(), ctx) };
        assert_eq!(hit, expected);
        let count = if name.contains("spot") {
            1
        } else if tag == 0x1a2 {
            2
        } else {
            3
        };
        EVENTS.with_borrow(|calls| assert_eq!(calls, &["contains", "lookup", "dispose"][..count]));
    }

    fn row(i: u32) -> (Key, Value) {
        (
            [i; 5],
            Value {
                name: format!("v{i}"),
                rest: [0; 7],
            },
        )
    }

    fn context(rows: Assoc) -> Context {
        Context {
            prefix: [0; 0x188],
            rows,
            gap: [0; 0x78],
            pending: ["", "case", "x\0z", "é"]
                .map(|s| (s.to_owned(), [0; 4]))
                .into(),
        }
    }

    #[test]
    fn layout() {
        assert_eq!(offset_of!(Context, rows), 0x188);
        assert_eq!(offset_of!(Context, pending), 0x220);
        assert_eq!(size_of::<(String, [usize; 4])>(), 56);
        assert_eq!(size_of::<(Key, Value)>(), 104);
        assert_eq!(size_of::<Rows<'_>>(), 72);
        assert_eq!(size_of::<Work<'_>>(), 112);
        assert!(!std::mem::needs_drop::<Rows<'_>>());
    }

    #[test]
    fn short_circuit_and_pending() {
        for rows in [Assoc::Tree(BTreeMap::new()), Assoc::Ring(VecDeque::new())] {
            let ctx = context(rows);
            for name in ["spot", "offset-spot", "spotx"] {
                check(&ctx, name, 0, true);
            }
            for tag in [0, 0x1a1, 0x1a2, 0x1a3, u16::MAX] {
                for name in ["SPOT", "Case", "x\0y", "missing"] {
                    check(&ctx, name, tag, tag == 0x1a2);
                }
                for name in ["", "case", "x\0z", "é"] {
                    check(&ctx, name, tag, true);
                }
            }
        }
    }

    #[test]
    fn tree_and_wrapped_ring() {
        let tree = context(Assoc::Tree((0..257).map(row).collect()));
        for i in [0, 127, 256, 257] {
            check(&tree, &format!("v{i}"), 1, i < 257);
        }
        for n in 2..18 {
            for shift in 1..n {
                let mut deque: VecDeque<_> = (0..n).map(row).collect();
                for i in 0..shift {
                    deque.pop_front();
                    deque.push_back(row(n + i));
                }
                assert!(!deque.as_slices().1.is_empty());
                let ctx = context(Assoc::Ring(deque));
                for i in [shift - 1, shift, n - 1, n, n + shift - 1, n + shift] {
                    check(&ctx, &format!("v{i}"), 1, (shift..n + shift).contains(&i));
                }
            }
        }
    }
}
