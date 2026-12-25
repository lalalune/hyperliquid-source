//! Key 5 in slot 39. The visitor at 0x43d10f0 has 18 payload slots
//! followed by the variant stream. Ordinals and field order are observed.
//! The protocol names of these alternatives are unknown.
use super::{
    ReductionNode,
    signature_tracker::{Node, count},
};
use std::collections::BTreeSet;

pub type Pair<'a> = [&'a str; 2];
pub type Pairs<'a> = Vec<(&'a str, &'a str)>;
pub type Member = (u8, [u8; 20], u8);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Choice<'a> {
    Two(Pair<'a>),
    Empty,
    One(&'a str),
}

/// The suffix identifies the first alternative using this grouping.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fields0<'a>(pub u64, pub Pair<'a>, pub Pair<'a>);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fields2<'a>(
    pub u64,
    pub &'a str,
    pub &'a str,
    pub Pair<'a>,
    pub Pair<'a>,
);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fields7<'a>(
    pub &'a str,
    pub Choice<'a>,
    pub Pair<'a>,
    pub Vec<(&'a str, u8)>,
);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fields9<'a>(pub &'a str, pub Pairs<'a>, pub &'a str);

/// 0x442e0b0 is shared between the V10 list and V11's second field.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NamedMap<'a>(pub &'a str, pub Pairs<'a>);

/// Collections retain the visit order, including an in-order walk in V3.
/// Ord is used only for detecting repeated keys, never to order the input.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoteKey<'a> {
    V0(Fields0<'a>),
    V1(u64, Pair<'a>, Pair<'a>, Vec<Pair<'a>>),
    V2(Fields2<'a>),
    V3(u64, Vec<Fields2<'a>>, Pair<'a>),
    V4(u64, &'a str),
    V5(u64, Fields0<'a>),
    V6(u64, &'a str),
    V7(Fields7<'a>),
    V8(Fields7<'a>, Vec<Fields7<'a>>),
    V9(Fields9<'a>),
    V10(Fields9<'a>, Vec<NamedMap<'a>>),
    V11(u64, NamedMap<'a>),
    V12(Vec<Member>),
}

fn text(node: &mut Node, index: usize, value: &str) {
    node.put(index, &count(value.len()));
    node.put(index, value.as_bytes());
}

// 0x3657ce0 writes separate columns. 0x46f4970 visits both strings
// in one column and appends a length to the other column.
fn pair(node: &mut Node, values: Pair<'_>) {
    text(node, 0, values[0]);
    text(node, 1, values[1]);
}

fn array(node: &mut Node, values: Pair<'_>) {
    for name in values {
        text(node, 0, name);
    }
    node.put(1, &count(2));
}

fn first(node: &mut Node, value: &Fields0<'_>) {
    node.put(0, &value.0.to_le_bytes());
    pair(node.sub(1, 2), value.1);
    array(node.sub(2, 2), value.2);
}

fn second(node: &mut Node, value: &Fields2<'_>) {
    node.put(0, &value.0.to_le_bytes());
    text(node, 1, value.1);
    text(node, 2, value.2);
    pair(node.sub(3, 2), value.3);
    array(node.sub(4, 2), value.4);
}

fn map<T>(
    node: &mut Node,
    entries: &[(&str, T)],
    mut emit: impl FnMut(&mut Node, &T) -> Option<()>,
) -> Option<()> {
    let mut seen = BTreeSet::new();
    for (key, value) in entries {
        if !seen.insert(*key) {
            return None;
        }
        text(node, 0, key);
        emit(node, value)?;
    }
    node.put(2, &count(entries.len()));
    Some(())
}

fn seventh(node: &mut Node, value: &Fields7<'_>) -> Option<()> {
    text(node, 0, value.0);
    let choice = node.sub(1, 3);
    let tag = match value.1 {
        Choice::Two(items) => {
            array(choice.sub(0, 2), items);
            0
        }
        Choice::Empty => 1,
        Choice::One(item) => {
            text(choice, 1, item);
            2
        }
    };
    choice.put(2, &count(tag));
    pair(node.sub(2, 2), value.2);
    map(node.sub(3, 3), &value.3, |n, &kind| {
        if kind > 6 {
            return None;
        }
        n.sub(1, 1).put(0, &u64::from(kind).to_le_bytes());
        Some(())
    })
}

fn text_map(node: &mut Node, values: &Pairs<'_>) -> Option<()> {
    map(node, values, |n, v| {
        text(n, 1, v);
        Some(())
    })
}

fn ninth(node: &mut Node, value: &Fields9<'_>) -> Option<()> {
    text(node, 0, value.0);
    text_map(node.sub(1, 3), &value.1)?;
    text(node, 2, value.2);
    Some(())
}

fn named(node: &mut Node, item: &NamedMap<'_>) -> Option<()> {
    text(node, 0, item.0);
    text_map(node.sub(1, 3), &item.1)
}

fn members(node: &mut Node, entries: &[Member]) -> Option<()> {
    for (kind, address, byte) in entries {
        if *kind > 4 {
            return None;
        }
        let item = node.sub(0, 3);
        item.sub(0, 1).put(0, &u64::from(*kind).to_le_bytes());
        item.put(1, address);
        item.put(2, &[*byte]);
    }
    node.put(1, &count(entries.len()));
    Some(())
}

/// Reduce the successive key-5 payloads into child 9 of the outer key
/// visitor. The caller leaves child 9 absent when no such key was seen.
pub fn reduce(keys: &[VoteKey<'_>]) -> Option<ReductionNode> {
    collect(keys)?.reduce()
}

// Slot 32 needs the unreduced children. Several P values can contribute
// to a single leaf, including across separate optional outer keys.
pub(super) fn collect(keys: &[VoteKey<'_>]) -> Option<Node> {
    use VoteKey::*;
    if keys.is_empty() {
        return None;
    }
    let mut node = Node::branch(19);
    let mut seen = BTreeSet::new();
    for key in keys {
        if !seen.insert(key) {
            return None;
        }
        let tag = match key {
            V0(v) => {
                first(node.sub(0, 3), v);
                0
            }
            V1(n, a, b, entries) => {
                let v = node.sub(1, 4);
                v.put(0, &n.to_le_bytes());
                pair(v.sub(1, 2), *a);
                pair(v.sub(2, 2), *b);
                let list = v.sub(3, 2);
                for item in entries {
                    pair(list.sub(0, 2), *item);
                }
                list.put(1, &count(entries.len()));
                1
            }
            V2(v) => {
                second(node.sub(2, 5), v);
                2
            }
            V3(n, entries, names) => {
                let v = node.sub(3, 3);
                v.put(0, &n.to_le_bytes());
                let list = v.sub(1, 2);
                let mut unique = BTreeSet::new();
                for item in entries {
                    if !unique.insert(item) {
                        return None;
                    }
                    second(list.sub(0, 5), item);
                }
                list.put(1, &count(entries.len()));
                pair(v.sub(2, 2), *names);
                3
            }
            V4(n, name) => {
                node.put(4, &n.to_le_bytes());
                text(&mut node, 5, name);
                4
            }
            V5(n, v) => {
                node.put(6, &n.to_le_bytes());
                first(node.sub(7, 3), v);
                5
            }
            V6(n, name) => {
                node.put(8, &n.to_le_bytes());
                text(&mut node, 9, name);
                6
            }
            V7(v) => {
                seventh(node.sub(10, 4), v)?;
                7
            }
            V8(v, entries) => {
                let outer = node.sub(11, 2);
                seventh(outer.sub(0, 4), v)?;
                let list = outer.sub(1, 2);
                for item in entries {
                    seventh(list.sub(0, 4), item)?;
                }
                list.put(1, &count(entries.len()));
                8
            }
            V9(v) => {
                ninth(node.sub(12, 3), v)?;
                9
            }
            V10(v, rows) => {
                ninth(node.sub(13, 3), v)?;
                let list = node.sub(14, 2);
                for item in rows {
                    named(list.sub(0, 2), item)?;
                }
                list.put(1, &count(rows.len()));
                10
            }
            V11(n, item) => {
                node.put(15, &n.to_le_bytes());
                named(node.sub(16, 2), item)?;
                11
            }
            V12(rows) => {
                members(node.sub(17, 2), rows)?;
                12
            }
        };
        node.put(18, &count(tag));
    }
    Some(node)
}
