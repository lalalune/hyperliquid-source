use dex_registry::registry::{
    admission::{Admission, AdmissionError},
    asset::{AssetMetadata, AssetRecord},
    oracle::Clearinghouse,
    Pdi,
};

fn main() {
    let mut state = Clearinghouse {
        metadata: AssetMetadata {
            pdi: Pdi(1),
            records: vec![],
        },
        oracle: vec![],
        tracked: Some(Default::default()),
        overrides: Some(Default::default()),
    };
    let rules = Admission {
        prefix: "xy",
        require_flag: true,
        kind: 0,
    };
    for (name, flag, count) in [
        ("xy:", 0, 15),
        ("xy:", 0, 14),
        ("xy:", 1, 0),
        ("xy:abcdefghij", 1, 0),
        ("xy:a", 1, 0),
        ("xy:12345678!", 1, 0),
        ("xy:123456789", 1, 0),
        ("zz:a", 1, 0),
    ] {
        state.metadata.records.resize(
            count,
            AssetRecord {
                name: b"B".to_vec(),
                key: 1,
                flag: 1,
                decimals: 4,
            },
        );
        let e = state
            .check_asset(&state, rules, name.as_bytes(), flag, 0)
            .unwrap_err();
        println!(
            "{:x} {}",
            e.tag().unwrap(),
            e.owned_message().unwrap_or_default()
        );
    }
    for e in [
        AdmissionError::IndexOverflow,
        AdmissionError::NameLength,
        AdmissionError::UnsupportedKind(4),
        AdmissionError::UntrackedLimit,
    ] {
        assert_eq!(e.owned_message(), None);
    }
}
