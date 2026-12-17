//! RE-010 #3924. `quantity_text` against the #115 quantity helper `0x44a61d0`
//! for values whose Dragon scale needs nine or more 32-bit digits.
//!
//! `quantity-text.tsv` holds the texts of `0x44a61d0` interpreted from the ELF
//! by `research/work-items/RE-010-node115-quantity-text-bignum/verify.py`,
//! which decodes the SSE shift loop of `Big32x40::mul_pow2` `0x167de30`
//! locally. `rounds` counts the vector loop iterations of each run.
use action_dispatch::reply::quantity_text;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-quantity-text-bignum/quantity-text.tsv"
);

struct Row {
    name: &'static str,
    bits: u64,
    rounds: u32,
    text: &'static str,
}

fn rows() -> Vec<Row> {
    VECTORS
        .lines()
        .skip(1)
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 4, "{line}");
            Row {
                name: fields[0],
                bits: u64::from_str_radix(fields[1], 16).unwrap(),
                rounds: fields[2].parse().unwrap(),
                text: fields[3],
            }
        })
        .collect()
}

#[test]
fn quantity_text_matches_the_helper_through_the_vector_shift_loop() {
    let rows = rows();
    assert_eq!(rows.len(), 315);
    assert_eq!(rows.iter().filter(|row| row.rounds > 0).count(), 312);
    for row in &rows {
        assert_eq!(
            quantity_text(f64::from_bits(row.bits)),
            row.text,
            "{} {:016x}",
            row.name,
            row.bits
        );
    }
    // The largest magnitudes, both signs.
    let max = rows.iter().find(|row| row.name == "max").unwrap();
    assert_eq!(max.bits, f64::MAX.to_bits());
    assert_eq!(quantity_text(-f64::MAX), format!("-{}", max.text));
}

#[test]
fn shortest_scientific_and_untrimmed_renderers_miss_large_vectors() {
    let rows = rows();
    let misses = |render: &dyn Fn(f64) -> String| {
        rows.iter()
            .filter(|row| row.rounds > 0 && render(f64::from_bits(row.bits)) != row.text)
            .count()
    };
    // Shortest round-trip digits padded with zeros, as Display without a precision.
    assert!(misses(&|v| format!("{v}.0")) > 0, "shortest Display");
    assert!(misses(&|v| format!("{v:.10}")) > 0, "no trimming");
    assert!(misses(&|v| format!("{v:e}")) > 0, "scientific");
    // 1e78 is the first decimal power on the vector path; its exact digits differ
    // from the shortest ones after the 17th.
    let row = rows.iter().find(|row| row.name == "1e78").unwrap();
    assert_eq!(&row.text[..17], "10000000000000000");
    assert_ne!(row.text, format!("{}.0", 1e78));
}
