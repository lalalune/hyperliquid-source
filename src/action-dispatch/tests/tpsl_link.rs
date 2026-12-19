//! RE-010 #3924. `tpsl_link::LinkBook::link_tpsl_children` against the four
//! #115 link functions `0x23dfa20`, `0x23df180`, `0x58edb20` and `0x58ee320`.
//!
//! `vectors.tsv` holds, per function and case, the book state that
//! `research/work-items/RE-010-node115-tpsl-parent-link/verify.py` built, the
//! arguments, and the state the target left. State tokens: `index=OID>SLOT,..`
//! (the oid index), `sN=USER:ORDER` or `sN=vacant` (slab slots) and
//! `USER=ORDER,..` (orders off the book). An order is
//! `OID[^PARENT][[CHILD;..]][*]`; `*` marks a value whose enum tag is 2 (the
//! record starts at +8) and, like `users=` and `oids=` (sorted VecDeque with
//! a rotation, or BTreeMap of one or two levels), only chooses the layout.
//! `writes` names the record fields whose bytes the run changed.
use std::collections::BTreeSet;

use action_dispatch::tpsl_link::{LinkBook, OrderLinks, User};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-010-node115-tpsl-parent-link/vectors.tsv");

fn user(name: &str) -> User {
    let mut address = [0u8; 20];
    for (i, byte) in address.iter_mut().enumerate() {
        *byte = 0x40 + i as u8;
    }
    match name {
        "A" => {}
        "B" => address[19] = 0x60,
        "C" => address[3] = 0,
        _ => panic!("user {name}"),
    }
    address
}

fn order(text: &str) -> OrderLinks {
    let text = text.trim_end_matches('*');
    let (head, children) = match text.split_once('[') {
        Some((head, rest)) => (
            head,
            rest.strip_suffix(']')
                .unwrap()
                .split(';')
                .map(|c| c.parse().unwrap())
                .collect(),
        ),
        None => (text, Vec::new()),
    };
    let (oid, parent) = match head.split_once('^') {
        Some((oid, parent)) => (oid.parse().unwrap(), Some(parent.parse().unwrap())),
        None => (head.parse().unwrap(), None),
    };
    OrderLinks {
        oid,
        parent,
        children,
    }
}

fn render_order(order: &OrderLinks) -> String {
    let mut out = order.oid.to_string();
    if let Some(parent) = order.parent {
        out += &format!("^{parent}");
    }
    if !order.children.is_empty() {
        let children: Vec<String> = order.children.iter().map(u64::to_string).collect();
        out += &format!("[{}]", children.join(";"));
    }
    out
}

/// A parsed state: the book, the named slab slots with their user names,
/// and the off-book users' names in token order.
struct State {
    book: LinkBook,
    slots: Vec<(usize, String)>,
    users: Vec<String>,
}

fn parse(text: &str) -> State {
    let mut book = LinkBook::default();
    let mut slots: Vec<(usize, String)> = Vec::new();
    let mut users = Vec::new();
    for token in text.split_whitespace() {
        let (key, value) = token.split_once('=').unwrap();
        match key {
            "index" => {
                book.index = value
                    .split(',')
                    .map(|e| {
                        let (oid, slot) = e.split_once('>').unwrap();
                        (oid.parse().unwrap(), slot.parse().unwrap())
                    })
                    .collect()
            }
            "users" | "oids" => {}
            _ if key.starts_with('s') => {
                let slot: usize = key[1..].parse().unwrap();
                if book.slab.len() <= slot {
                    book.slab.resize(slot + 1, None);
                }
                match value.split_once(':') {
                    Some((name, text)) => {
                        book.slab[slot] = Some((user(name), order(text)));
                        slots.push((slot, name.to_string()));
                    }
                    None => {
                        assert_eq!(value, "vacant");
                        slots.push((slot, String::new()));
                    }
                }
            }
            _ => {
                book.off_book
                    .push((user(key), value.split(',').map(order).collect()));
                users.push(key.to_string());
            }
        }
    }
    slots.sort();
    State { book, slots, users }
}

fn render(state: &State) -> String {
    let mut out = Vec::new();
    for (slot, name) in &state.slots {
        out.push(match &state.book.slab[*slot] {
            None => format!("s{slot}=vacant"),
            Some((_, order)) => format!("s{slot}={name}:{}", render_order(order)),
        });
    }
    for (name, (_, orders)) in state.users.iter().zip(&state.book.off_book) {
        let orders: Vec<String> = orders.iter().map(render_order).collect();
        out.push(format!("{name}={}", orders.join(",")));
    }
    out.join(" ")
}

/// Record fields whose values differ between two states of one book.
fn writes(before: &State, after: &State) -> String {
    let mut out = BTreeSet::new();
    let mut compare = |name: String, old: &OrderLinks, new: &OrderLinks| {
        if old.parent != new.parent {
            out.insert(format!("{name}.parent"));
        }
        if old.children != new.children {
            out.insert(format!("{name}.children"));
        }
    };
    for (slot, _) in &before.slots {
        if let (Some((_, old)), Some((_, new))) =
            (&before.book.slab[*slot], &after.book.slab[*slot])
        {
            compare(format!("s{slot}:{}", old.oid), old, new);
        }
    }
    for (i, name) in before.users.iter().enumerate() {
        for (old, new) in before.book.off_book[i]
            .1
            .iter()
            .zip(&after.book.off_book[i].1)
        {
            compare(format!("{name}:{}", old.oid), old, new);
        }
    }
    if out.is_empty() {
        "-".to_string()
    } else {
        out.into_iter().collect::<Vec<_>>().join(" ")
    }
}

#[test]
fn link_model_matches_the_four_link_functions() {
    let mut rows = 0;
    let mut kinds = BTreeSet::new();
    for line in VECTORS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let (kind, case, state, who, parent, children, after, written) =
            (f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
        let before = parse(state);
        let mut model = parse(state);
        let children: Vec<u64> = if children == "-" {
            Vec::new()
        } else {
            children.split(',').map(|c| c.parse().unwrap()).collect()
        };
        model
            .book
            .link_tpsl_children(&user(who), parent.parse().unwrap(), children);
        assert_eq!(render(&model), after.replace('*', ""), "{kind} {case}");
        assert_eq!(
            writes(&before, &model),
            written,
            "{kind} {case}: written fields"
        );
        rows += 1;
        kinds.insert(kind);
    }
    assert_eq!(kinds.len(), 4);
    assert_eq!(rows, 104);
}

#[test]
fn indexed_oid_is_not_searched_off_book() {
    let a = user("A");
    let mut book = LinkBook {
        index: vec![(777, 0)],
        slab: vec![None],
        off_book: vec![(a, vec![OrderLinks::new(101), OrderLinks::new(777)])],
    };
    book.link_tpsl_children(&a, 777, vec![101]);
    assert_eq!(book.off_book[0].1[1], OrderLinks::new(777));
    assert_eq!(book.off_book[0].1[0].parent, Some(777));
}
