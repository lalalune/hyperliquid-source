//! RE-004 #3908. Exact-precision binary64 text of node #115.
//!
//! `vectors.tsv` holds the text of `float_to_decimal_common_exact<f64>` `0x167bc20`
//! (and the same text through `<f64 as Display>::fmt` `0x1688740`), interpreted from
//! the pinned ELF with its Grisu `0x1682ee0`, Dragon `0x1683960` and bignum callees by
//! `research/work-items/RE-004-node115-exact-float-ties/verify.py`. `decision` is the
//! branch of the Dragon epilogue that the run took; `equal-*` rows are exact ties.
//!
//! The reconstruction writes quantities with `format!("{value:.10}")` (for example
//! `quantity_text` in `action-dispatch`). This test checks that `format!` with a
//! precision gives the #115 text on every row, so ties round half to even, and that a
//! round-half-away-from-zero formatter misses exactly the ties that #115 rounds down.

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-004-node115-exact-float-ties/vectors.tsv");

struct Row {
    name: &'static str,
    bits: u64,
    precision: usize,
    plus: bool,
    decision: &'static str,
    rounds: u32,
    text: &'static str,
}

fn rows() -> Vec<Row> {
    let mut lines = VECTORS.lines();
    assert_eq!(
        lines.next(),
        Some("name\tbits\tprecision\tsign\tmaxlen\tlimit\tpath\tdecision\trounds\ttext")
    );
    lines
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [name, bits, precision, sign, _, _, _, decision, rounds, text] = fields[..] else {
                panic!("bad row: {line}");
            };
            Row {
                name,
                bits: u64::from_str_radix(bits, 16).unwrap(),
                precision: precision.parse().unwrap(),
                plus: sign == "+",
                decision,
                rounds: rounds.parse().unwrap(),
                text,
            }
        })
        .collect()
}

fn fixed(value: f64, precision: usize, plus: bool) -> String {
    if plus {
        format!("{value:+.precision$}")
    } else {
        format!("{value:.precision$}")
    }
}

/// Round half away from zero, from the exact decimal digits. Every binary64 value has at
/// most 1,074 fraction digits, so precision + 1,100 prints it without rounding.
fn half_away(value: f64, precision: usize, plus: bool) -> String {
    if !value.is_finite() {
        return fixed(value, precision, plus);
    }
    let exact = format!("{:.*}", precision + 1100, value.abs());
    let (int_part, frac) = exact.split_once('.').unwrap();
    let mut digits: Vec<u8> = int_part
        .bytes()
        .chain(frac.bytes().take(precision))
        .collect();
    if frac.as_bytes()[precision] >= b'5' {
        let mut at = digits.len();
        loop {
            if at == 0 {
                digits.insert(0, b'1');
                break;
            }
            at -= 1;
            if digits[at] == b'9' {
                digits[at] = b'0';
            } else {
                digits[at] += 1;
                break;
            }
        }
    }
    let split = digits.len() - precision;
    let mut text = String::from(if value.is_sign_negative() {
        "-"
    } else if plus {
        "+"
    } else {
        ""
    });
    text.push_str(std::str::from_utf8(&digits[..split]).unwrap());
    if precision > 0 {
        text.push('.');
        text.push_str(std::str::from_utf8(&digits[split..]).unwrap());
    }
    text
}

#[test]
fn format_with_a_precision_gives_the_115_exact_text() {
    let rows = rows();
    assert_eq!(rows.len(), 166);
    let count = |d: &str| rows.iter().filter(|row| row.decision == d).count();
    assert_eq!(
        (
            count("equal-even"),
            count("equal-odd"),
            count("equal-empty")
        ),
        (39, 33, 3)
    );
    assert_eq!(rows.iter().filter(|row| row.rounds > 0).count(), 22);
    for row in &rows {
        assert_eq!(
            fixed(f64::from_bits(row.bits), row.precision, row.plus),
            row.text,
            "{} {:016x} .{}",
            row.name,
            row.bits,
            row.precision
        );
    }
    // The ties named in the continuation: 2^-11 at 10 places rounds to the even 2.
    let tie = rows
        .iter()
        .find(|row| row.name == "tie-p10-1*2^-11")
        .unwrap();
    assert_eq!(
        (tie.bits, tie.text),
        (0x3f40_0000_0000_0000, "0.0004882812")
    );
    assert_eq!(format!("{:.10}", 2f64.powi(-11)), "0.0004882812");
}

#[test]
fn half_away_from_zero_misses_exactly_the_ties_rounded_down() {
    let rows = rows();
    let missed: Vec<&Row> = rows
        .iter()
        .filter(|row| half_away(f64::from_bits(row.bits), row.precision, row.plus) != row.text)
        .collect();
    assert_eq!(missed.len(), 42);
    assert!(
        missed
            .iter()
            .all(|row| row.decision == "equal-even" || row.decision == "equal-empty"),
        "a non-tie row differs"
    );
    let tie = rows
        .iter()
        .find(|row| row.name == "tie-p10-1*2^-11")
        .unwrap();
    assert_eq!(
        half_away(f64::from_bits(tie.bits), 10, false),
        "0.0004882813"
    );
}
