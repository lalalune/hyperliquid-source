//! RE-010 #3924. `quantity_text` against the #115 quantity helper `0x44a61d0`
//! for values whose Dragon bignums need nine or more 32-bit digits: values
//! from 2^259 + 1 ulp up, and values below 1 whose Grisu attempt gives up with
//! a nine-digit operand at 0x1685dbd (k <= -88, up to 2^-290, or k = -87 with a
//! mantissa of at least 17917957937422434, up to 2^-286).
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
    assert_eq!(rows.len(), 342);
    assert_eq!(rows.iter().filter(|row| row.rounds > 0).count(), 331);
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
fn values_below_one_that_reach_the_vector_loop_print_zero() {
    // These rows reach the loop through 0x1685dbd with a negative exponent.
    // Their digits fall below the 10^-10 limit, so the text is 0.0 whatever the
    // loop computes; for negative values that needs the helper's -0.0 rule.
    let rows = rows();
    let tiny: Vec<&Row> = rows
        .iter()
        .filter(|row| f64::from_bits(row.bits).abs() < 1.0)
        .collect();
    assert_eq!(tiny.len(), 27);
    assert_eq!(tiny.iter().filter(|row| row.rounds > 0).count(), 19);
    for row in &tiny {
        let value = f64::from_bits(row.bits);
        assert_eq!(row.text, "0.0", "{}", row.name);
        assert_eq!(quantity_text(value), row.text, "{}", row.name);
        if value.is_sign_negative() {
            assert_eq!(format!("{value:.10}"), "-0.0000000000", "{}", row.name);
        }
    }
    assert_eq!(tiny.iter().filter(|row| row.bits >> 63 == 1).count(), 4);
    // k = -87 (2^-290, 2^-286]: the loop needs a mantissa of at least
    // 17917957937422434; the rows on both sides of it.
    for (name, rounds) in [("v0-k87-8.0035e-87", 1), ("v0-k87-8d-7.9951e-87", 0)] {
        let row = tiny.iter().find(|row| row.name == name).unwrap();
        assert_eq!(row.rounds, rounds, "{name}");
        assert!((2.0f64.powi(-290)..=2.0f64.powi(-286)).contains(&f64::from_bits(row.bits)));
    }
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
