// Helper stubs admit synthetic numbers. Only test the surrounding object/sequence guards.
use crate::structs::{at_1e64540, at_1e94260, at_1f92200};

fn check<T: serde::de::DeserializeOwned>(name: &str, alias: &str) {
    let ok = |s: &str| serde_json::from_str::<T>(s).is_ok();
    assert!(ok(&format!(r#"{{"{name}":1}}"#)));
    assert!(ok(&format!(r#"{{"extra":[0],"{alias}":1}}"#)));
    assert!(!ok(&format!(r#"{{"{name}":1,"{alias}":2}}"#)));
    assert!(!ok(&format!(r#"{{"{name}x":1}}"#)));
    assert!(!ok("{}"));
    assert!(ok("[1]"));
    assert!(!ok("[]"));
    assert!(!ok("[1,2]"));
}

#[test]
fn receipt_keys() {
    check::<at_1e64540::ParamsObject>("block_id", "blockId");
}

#[test]
fn number_keys() {
    check::<at_1e94260::ParamsObject>("number", "number");
    check::<at_1f92200::ParamsObject>("number", "number");
}
