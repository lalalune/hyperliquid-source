"""Append-only test variant for the corrected local engine. Preserve the historical probe."""
from pathlib import Path

src = Path("research/work-items/RE-001-node115-integration-20261217/approved-builders/probe.rs")
probe = src.read_text()
old = "discrepancies[2] += usize::from(status != 422);"
if not (probe.count(old) == 1):
    raise AssertionError()
probe = probe.replace(old, '''discrepancies[2] += usize::from(status != 500 ||
            body != r#"{"error":"approvedBuilders requires state that is not loaded"}"#);''')
start = probe.index("    assert!(", probe.index("= full.unwrap();"))
end = probe.index("    check(&mut model(), owner, expected);", start)
replacement = '''    let new_key = [0x55; 20];
    eng.write().unwrap().approve_builder_fee(owner, new_key, 0.00001).unwrap();
    let mut keys: Vec<String> = serde_json::from_str(expected).unwrap();
    keys.push(format!("0x{}", "55".repeat(20)));
    keys.sort_unstable();
    let eleven = serde_json::to_string(&keys).unwrap();
    check(&mut model(), owner, &eleven);
    assert!(eng.write().unwrap().approve_builder_fee(owner, key, 0.00032).is_err());
    assert!(eng.write().unwrap().approve_builder_fee(owner, [0x66; 20], 0.00001).is_err());
    check(&mut model(), owner, &eleven);
    eng.write().unwrap().approve_builder_fee(owner, new_key, 0.0).unwrap();
    eng.write().unwrap().approve_builder_fee(owner, key, 0.00032).unwrap();
'''
probe = probe[:start] + replacement + probe[end:]
if not (probe.count("valid=24 invalid=5") == 1):
    raise AssertionError()
print(probe.replace("valid=24 invalid=5", "valid=26 invalid=5"), end="")
