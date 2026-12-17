#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod l1;
use l1::L1Map;
use serde::Deserialize;
use std::{collections::BTreeSet, hint::black_box};

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
enum Inner {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    Nested(Inner),
}

type Addresses = BTreeSet<[u8; 20]>;
type Map = L1Map<Action, Addresses>;
const _: () = {
    assert!(std::mem::size_of::<(Action, Addresses)>() == 32);
    assert!(std::mem::offset_of!((Action, Addresses), 1) == 8);
};
pub fn exercise_all(s: &str) {
    black_box(consume as fn(_, _));
    let _ = black_box(rmp_serde::from_slice::<Map>(s.as_bytes()));
    let _ = black_box(serde_json::from_str::<Map>(s));
}
#[inline(never)]
fn consume(addrs: Addresses, visit: fn([u8; 20])) {
    for item in addrs {
        visit(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_sets_and_duplicates() {
        let keys = [
            Action::A,
            Action::B,
            Action::C,
            Action::D,
            Action::E,
            Action::F,
            Action::G,
            Action::H,
            Action::I,
            Action::J,
            Action::K,
            Action::L,
            Action::M,
            Action::N,
            Action::O,
            Action::Nested(Inner::A),
            Action::Nested(Inner::B),
            Action::Nested(Inner::C),
            Action::Nested(Inner::D),
            Action::Nested(Inner::E),
            Action::Nested(Inner::F),
            Action::Nested(Inner::G),
            Action::Nested(Inner::H),
        ];
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        let pairs: Vec<_> = keys
            .into_iter()
            .rev()
            .map(|k| (k, Addresses::from([[42; 20]])))
            .collect();
        assert!(Map::from_unique_rows(pairs).is_some());
        assert!(serde_json::from_str::<Map>("[]").is_ok());
        assert!(serde_json::from_str::<Map>(r#"[["A",[]],[{"Nested":"A"},[]]]"#).is_ok());
        assert!(
            serde_json::from_str::<Map>(r#"[["A",[]],["B",[]],["A",[]]]"#)
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate key")
        );
        assert!(serde_json::from_str::<Map>(r#"[["A",[[1,2]]]]"#).is_err());
        let buf = rmp_serde::to_vec(&vec![("A", vec![[1u8; 20]])]).unwrap();
        assert!(rmp_serde::from_slice::<Map>(&buf).is_ok());
        assert!(rmp_serde::from_slice::<Map>(&buf[..buf.len() - 1]).is_err());
    }
}
