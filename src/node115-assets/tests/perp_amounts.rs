//! Node #115 0x37bf640..0x37bf82b. Expected high-scale bits use .rodata at 0x7c8b68.
use node115_assets::perp_amounts::{AmountAsset, AmountMeta, AmountRow};
use node115_assets::{Pdi, PerpAsset, Szi};

fn row(id: u64, raw: i64) -> AmountRow {
    AmountRow::new(PerpAsset(id), Szi(raw))
}

fn meta() -> AmountMeta {
    AmountMeta::new(
        Pdi(1),
        vec![
            AmountAsset::new("α".into(), 2),
            AmountAsset::new(String::new(), 255),
            AmountAsset::new("unit".into(), 0),
        ],
    )
}

#[test]
fn signed_sizes_use_the_full_byte_and_clone_nonempty_names() {
    let meta = meta();
    assert!(meta.named_amounts(&[]).is_empty());
    let out = meta.named_amounts(&[
        row(10_000, -125),
        row(10_001, i64::MIN),
        row(10_002, i64::MAX),
        row(10_000, 0),
    ]);
    assert_eq!(out.len(), 4);
    assert_eq!(out[0], ("α".into(), -1.25));
    assert_eq!(out[1].0, "");
    assert_eq!(out[1].1.to_bits(), 0x8eee_07b2_7dd7_8b14);
    assert_eq!(out[2], ("unit".into(), 9223372036854775808.0));
    assert_eq!(out[3], ("α".into(), 0.0));
    assert_ne!(out[0].0.as_ptr(), out[3].0.as_ptr());
}

#[test]
fn zero_tolerates_missing_rows_and_wrong_namespace() {
    for id in [0, 9_999, 10_003, 19_999, 20_000, u64::MAX] {
        let out = meta().named_amounts(&[row(id, 0)]);
        assert!(out[0].0.is_empty());
        assert_eq!(out[0].1.to_bits(), 0);
    }
}

#[test]
fn nonzero_misses_unwind_after_a_successful_clone() {
    for id in [0, 10_003, 20_000] {
        for raw in [1, -1] {
            assert!(std::panic::catch_unwind(|| {
                meta().named_amounts(&[row(10_000, 1), row(id, raw)])
            })
            .is_err());
        }
    }
}
