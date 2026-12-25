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

#[no_mangle]
#[inline(never)]
pub fn find_name(iter: &mut Rows<'_>, name: &&str) -> bool {
    let wanted = *name;
    iter.any(|(_, v)| v.name == wanted)
}

fn main() {
    std::hint::black_box(<btree_map::Iter<Key, Value> as Iterator>::next as *const ());
    std::hint::black_box(find_name as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(size_of::<Rows<'_>>(), 72);
        assert_eq!(size_of::<(Key, Value)>(), 104);
        assert_eq!(offset_of!((Key, Value), 1), 24);
        assert_eq!(offset_of!(Value, name), 0);
    }

    fn check(mut rows: Rows<'_>, input: &[&str], wanted: &str) {
        let found = input.iter().position(|s| *s == wanted);
        assert_eq!(find_name(&mut rows, &wanted), found.is_some());
        let remaining: Vec<_> = rows.map(|(_, v)| v.name.as_str()).collect();
        assert_eq!(remaining, &input[found.map_or(input.len(), |i| i + 1)..]);
    }

    #[test]
    fn stop_at_first_equal_name() {
        let names = ["", "spot", "Spot", "sp\0t", "é", "spot"];
        for len in [0, 1, 2, 6, 11, 12, 24, 128, 257] {
            let mut tree = BTreeMap::new();
            let mut ring = VecDeque::with_capacity(len);
            let input = names.into_iter().cycle().take(len).collect::<Vec<_>>();
            let value = |s: &str| Value {
                name: s.to_owned(),
                rest: [0; 7],
            };
            for (i, s) in input.iter().enumerate() {
                tree.insert([i as u32; 5], value(s));
                ring.push_back(([i as u32; 5], value(s)));
            }
            if len > 1 {
                for _ in 0..len - 1 {
                    let item = ring.pop_front().unwrap();
                    ring.push_back(item);
                }
                assert!(!ring.as_slices().1.is_empty());
            }
            let ordered = ring
                .iter()
                .map(|(_, v)| v.name.as_str())
                .collect::<Vec<_>>();
            for wanted in ["", "spot", "Spot", "sp\0t", "é", "sp", "nope", "spot\0"] {
                check(Rows::Tree(tree.iter()), &input, wanted);
                check(Rows::Ring(ring.iter()), &ordered, wanted);
            }
        }
    }
}
