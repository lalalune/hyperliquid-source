#![forbid(unsafe_code)]
use dex_registry::schema::encode_uint_pairs;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[cfg_attr(not(test), allow(dead_code))]
enum Caps {
    Small(VecDeque<(u64, u64)>),
    Large(BTreeMap<u64, u64>),
}

enum Entries<'a> {
    Small(vec_deque::Iter<'a, (u64, u64)>),
    Large(btree_map::Iter<'a, u64, u64>),
}

#[repr(C)]
struct Encoder {
    out: Vec<u8>,
    config: [u8; 3],
    named: u8,
}

type Status = Result<(), String>;

#[inline(never)]
fn pairs(result: &mut Status, e: &mut Encoder, entries: Entries<'_>) {
    match entries {
        Entries::Small(d) => encode_uint_pairs(d.copied(), &mut e.out),
        Entries::Large(m) => encode_uint_pairs(m.map(|(&k, &v)| (k, v)), &mut e.out),
    }
    *result = Ok(());
}

#[inline(never)]
fn asset(result: &mut Status, e: &mut Encoder, caps: &Caps) {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xaf]);
        e.out.extend_from_slice(b"asset_to_oi_cap");
    }
    // Single-use iterator slot. Moving directly from the match produced
    // separate stores on the two paths with this compiler.
    let mut slot = Some(match caps {
        Caps::Small(d) => Entries::Small(d.iter()),
        Caps::Large(m) => Entries::Large(m.iter()),
    });
    pairs(result, e, slot.take().unwrap())
}

fn main() {
    black_box(asset as *const ());
    black_box(pairs as *const ());
}

#[test]
fn wrapped_and_tree_have_the_same_wire_form() {
    let mut d = VecDeque::with_capacity(3);
    d.push_back((0, 0));
    d.push_back((1, 127));
    d.pop_front();
    d.push_back((2, 128));
    d.push_back((1u64 << 32, 0));
    assert!(!d.as_slices().1.is_empty());
    let tree = d.iter().copied().collect();
    let expected = [
        0x93, 0x92, 1, 127, 0x92, 2, 0xcc, 128, 0x92, 0xcf, 0, 0, 0, 1, 0, 0, 0, 0, 0,
    ];
    for caps in [Caps::Small(d), Caps::Large(tree)] {
        for named in [0, 1, 2] {
            let mut e = Encoder {
                out: Vec::new(),
                config: [0; 3],
                named,
            };
            let mut status = Err(String::new());
            asset(&mut status, &mut e, &caps);
            assert!(status.is_ok());
            let key = if named == 0 {
                &[][..]
            } else {
                &b"\xafasset_to_oi_cap"[..]
            };
            assert_eq!(e.out, [key, &expected].concat());
        }
    }
}
