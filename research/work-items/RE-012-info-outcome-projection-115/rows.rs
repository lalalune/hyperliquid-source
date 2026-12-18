// SPDX-License-Identifier: MIT
//! Hybrid iterator adapted from the MIT RE-012-info-borrow-lend-rows-115 probe.
mod l1map {
    pub struct Rows<I>(I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            #[cfg(no_lower_bound)]
            return (0, self.0.size_hint().1);
            #[cfg(not(no_lower_bound))]
            self.0.size_hint()
        }
    }
    use std::collections::{BTreeMap, VecDeque};
    #[derive(Clone)]
    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
        Tree(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
                Self::Tree(t) => t.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Ring(q) => q.size_hint(),
                Self::Tree(t) => t.size_hint(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(q) => Iter::Ring(q.iter()),
                Self::Tree(t) => Iter::Tree(t.iter()),
            })
        }
    }
}
use l1map::L1Map;

// Layout model. The seven fieldless cases follow the MIT vote-ordering probe.
// The projection and cleanup alone establish only the one-byte width.
#[derive(Clone, Copy)]
pub enum Hint {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}
#[derive(Clone)]
pub struct SideMap<T>(pub [T; 2]);
#[derive(Clone)]
pub enum StoredRole {
    Standalone(SideMap<String>),
    Question,
    QuestionOutcome(String),
}
#[derive(Clone)]
pub struct Template {
    pub role: StoredRole,
    pub name: String,
    pub description: String,
    pub keywords: L1Map<String, Hint>,
}
pub enum Role {
    Standalone(SideMap<String>),
    Question,
    QuestionOutcome(String),
}
pub struct Output {
    pub id: String,
    #[cfg(not(shared_role))]
    pub role: Role,
    #[cfg(shared_role)]
    pub role: StoredRole,
    pub name: String,
    pub description: String,
    pub keywords: L1Map<String, Hint>,
}

#[no_mangle]
pub fn templates(rows: &L1Map<String, Template>) -> Vec<Output> {
    rows.iter()
        .map(|(id, v)| Output {
            id: id.clone(),
            #[cfg(not(shared_role))]
            role: match v.role.clone() {
                StoredRole::Standalone(sides) => Role::Standalone(sides),
                StoredRole::Question => Role::Question,
                StoredRole::QuestionOutcome(parent) => Role::QuestionOutcome(parent),
            },
            #[cfg(shared_role)]
            role: v.role.clone(),
            name: v.name.clone(),
            description: v.description.clone(),
            keywords: v.keywords.clone(),
        })
        .collect()
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Template>() == 128);
    assert!(size_of::<(String, Template)>() == 152);
    assert!(size_of::<Output>() == 152);
    assert!(size_of::<Hint>() == 1);
    assert!(offset_of!(Template, role) == 80);
    assert!(offset_of!(Template, keywords) == 48);
    assert!(offset_of!(Output, id) == 0);
    assert!(offset_of!(Output, role) == 104);
    assert!(offset_of!(Output, name) == 24);
    assert!(offset_of!(Output, description) == 48);
    assert!(offset_of!(Output, keywords) == 72);
};
