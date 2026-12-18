#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]
mod action;
mod base_types;
mod l1;
mod l1_map;
use action::VoteGlobalAction;
use l1::L1Map;
use std::hint::black_box;
type Validator = [u8; 32];
type CValidator = [u8; 20];
#[derive(serde::Deserialize)]
struct ValueState {
    vks: L1Map<Validator, ()>,
    hvs: L1Map<CValidator, ()>,
}
type Map = L1Map<VoteGlobalAction, ValueState>;
const _: () = assert!(std::mem::size_of::<(VoteGlobalAction, ValueState)>() == 304);
#[inline(never)]
fn consume<K>(xs: std::collections::BTreeMap<K, ()>, f: fn(K)) {
    for (k, ()) in xs {
        f(k)
    }
}
pub fn exercise_all(s: &str) {
    let _ = black_box(serde_json::from_str::<L1Map<u64, ValueState>>(s));
    let _ = black_box(serde_json::from_str::<L1Map<VoteGlobalAction, ()>>(s));
    black_box(consume::<Validator> as fn(_, _));
    let _ = black_box(serde_json::from_str::<Map>(s));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rows_and_tags() {
        let row = r#"["Ttt_",{"vks":[],"hvs":[]}]"#;
        assert!(serde_json::from_str::<Map>("[]").is_ok());
        assert!(serde_json::from_str::<Map>(&format!("[{row}]")).is_ok());
        let dup = format!("[{row},{row}]");
        assert!(serde_json::from_str::<Map>(&dup)
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate key"));
        assert!(serde_json::from_str::<Map>(&format!("[{row},3]")).is_err());
        assert!(serde_json::from_str::<Map>(&format!("[{row},[\"Ttt_\",{{}}]]")).is_err());
        assert!(serde_json::from_str::<Map>(&format!("[{row},[\"Unknown\",{{}}]]")).is_err());
        assert_eq!(std::mem::size_of::<VoteGlobalAction>(), 240);
        assert_eq!(std::mem::size_of::<ValueState>(), 64);
        assert_eq!(std::mem::offset_of!((VoteGlobalAction, ValueState), 1), 240);
    }
}
