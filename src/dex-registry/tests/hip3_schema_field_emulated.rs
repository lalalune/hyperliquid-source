//! Replays the node #115 HIP-3 `schema` field visitors against
//! `Hip3SchemaField::from_name` and `visitor_result_word`.
//!
//! `oracle.tsv` is re-derived by running `0x2b949e0`, `0x2b94b40`,
//! `0x443fe60`, `0x443ffc0` and `0x5469cd0` from their own bytes in the
//! offline interpreter (packet
//! `research/work-items/RE-007-i3920-hip3-schema-field-visitors`). Each cell is
//! the two result bytes the visitor wrote: the Ok discriminant, then the field
//! index.

use dex_registry::schema::{FieldVisitorMode, Hip3SchemaField};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-007-i3920-hip3-schema-field-visitors/oracle.tsv"
);

const COLUMNS: [(&str, FieldVisitorMode); 5] = [
    ("0x2b949e0", FieldVisitorMode::Json),
    ("0x2b94b40", FieldVisitorMode::MessagePack),
    ("0x443fe60", FieldVisitorMode::Json),
    ("0x443ffc0", FieldVisitorMode::MessagePack),
    ("0x5469cd0", FieldVisitorMode::MessagePack),
];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn rows() -> impl Iterator<Item = (Vec<u8>, Vec<u16>)> {
    ORACLE.lines().filter(|l| !l.starts_with('#')).map(|line| {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 1 + COLUMNS.len(), "{line}");
        let words = fields[1..]
            .iter()
            .map(|cell| {
                let b = hex(cell);
                u16::from_le_bytes([b[0], b[1]])
            })
            .collect();
        (hex(fields[0]), words)
    })
}

#[test]
fn header_names_the_five_visitors() {
    let head = ORACLE.lines().next().unwrap();
    let cols: Vec<&str> = head.split('\t').skip(1).collect();
    assert_eq!(cols, COLUMNS.map(|(va, _)| va));
}

#[test]
fn every_oracle_row_matches_the_model() {
    let mut checked = 0;
    for (name, words) in rows() {
        let field = Hip3SchemaField::from_name(&name);
        for ((va, mode), word) in COLUMNS.iter().zip(&words) {
            assert_eq!(
                field.visitor_result_word(*mode),
                *word,
                "{va} {:?}",
                String::from_utf8_lossy(&name)
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 1102 * 5);
}

#[test]
fn only_eight_names_select_a_field() {
    let selected: Vec<(String, u8)> = rows()
        .filter(|(_, w)| w[0] >> 8 != 7)
        .map(|(n, w)| (String::from_utf8(n).unwrap(), (w[0] >> 8) as u8))
        .collect();
    let mut expected = vec![
        ("name".to_string(), 0),
        ("full_name".to_string(), 1),
        ("deployer".to_string(), 2),
        ("oracle_updater".to_string(), 3),
        ("fee_recipient".to_string(), 4),
        ("override_fee_recipient".to_string(), 4),
        ("asset_to_oi_cap".to_string(), 5),
        ("sub_deployers".to_string(), 6),
    ];
    let mut got = selected;
    got.sort();
    expected.sort();
    assert_eq!(got, expected);
}

#[test]
fn unknown_and_near_miss_names_are_ignored_not_rejected() {
    for name in [
        &b"Name"[..],
        b"names",
        b"fee_recipients",
        b"feeRecipient",
        b"override_fee_recipien",
        b"",
        b"oracle-updater",
    ] {
        assert_eq!(Hip3SchemaField::from_name(name), Hip3SchemaField::Ignored);
    }
}

/// Mutation controls on the model: each altered model disagrees with the
/// oracle somewhere.
#[test]
fn altered_models_are_rejected() {
    let lowercase = |n: &[u8]| Hip3SchemaField::from_name(&n.to_ascii_lowercase());
    let no_alias = |n: &[u8]| match n {
        b"override_fee_recipient" => Hip3SchemaField::Ignored,
        _ => Hip3SchemaField::from_name(n),
    };
    let prefix = |n: &[u8]| {
        if n.starts_with(b"name") {
            Hip3SchemaField::Name
        } else {
            Hip3SchemaField::from_name(n)
        }
    };
    let models: [(&str, &dyn Fn(&[u8]) -> Hip3SchemaField); 3] = [
        ("case-insensitive", &lowercase),
        ("no alias", &no_alias),
        ("prefix match", &prefix),
    ];
    for (label, model) in models {
        let diverges = rows().any(|(name, words)| {
            model(&name).visitor_result_word(FieldVisitorMode::MessagePack) != words[1]
        });
        assert!(diverges, "{label} model was not rejected");
    }
}
