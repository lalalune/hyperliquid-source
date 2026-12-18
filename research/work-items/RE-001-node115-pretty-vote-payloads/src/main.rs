use serde_json::ser::{Kkk, Mmm, Qqq};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    black_box(serde_json::ser::emit_tag::<Qqq> as *const ());
    black_box(serde_json::ser::emit_tag::<Kkk> as *const ());
    black_box(serde_json::ser::emit_tag::<Mmm> as *const ());
    black_box(serde_json::ser::emit_ref::<serde_json::ser::Set> as *const ());
}
#[test]
fn cases() {
    use serde_json::ser::{Set, emit_ref, sample_tags};
    use serde_json::{Value, json};
    let mut expected = vec![json!({"qqq":null}), json!({"qqq":{"n":0,"m":u64::MAX}})];
    for payload in [json!("e"), json!("n"), json!("t"), json!({"m":u64::MAX})] {
        expected.push(json!({"kkk":payload}));
        expected.push(json!({"mmm":payload}));
    }
    let cases = sample_tags();
    assert_eq!(cases.len(), expected.len());
    for (bytes, want) in cases.iter().zip(expected) {
        assert_eq!(serde_json::from_slice::<Value>(bytes).unwrap(), want);
    }
    for values in [vec![], vec![u32::MAX, 0, 0]] {
        let mut bytes = Vec::new();
        let set = Set(values.into_iter().collect());
        emit_ref(&mut serde_json::Serializer::pretty(&mut bytes), &set).unwrap();
        assert_eq!(
            bytes,
            serde_json::to_vec_pretty(&json!({"l":set.0})).unwrap()
        );
    }
}
