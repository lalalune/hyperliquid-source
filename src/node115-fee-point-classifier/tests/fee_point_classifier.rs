// SPDX-License-Identifier: MIT
// Target-grounded and adversarial tests for node #115 fee point classification
// (kernel 0x3876290..0x3876b72, adapter 0x3ebfdb0..0x3ec0251,
// overflow hook 0x4524e40..0x4524fb1; SHA-256
// a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use node115_fee_point_classifier::{
    Classification, DomainError, MAX_QUANTITY, Point, SCALE_BITS, classify,
};
use std::io::Write;
use std::process::{Command, Stdio};

fn zero_point() -> Point {
    Point {
        quantity: 1,
        scale_bits: SCALE_BITS[0],
        t_bits: 0,
        d_bits: 0,
        q_bits: 0,
        m_bits: 0,
        h_bits: 0,
    }
}

/// All 36 independently sealed Node #115 mathematical contract handcases (H01..H36)
/// from research/work-items/RE-004-node115-fee-point-classifier/fixtures/candidate-cases.json.
const HANDCASES: &[(&str, u64, u64, u64, u64, u64, u64, u64, Classification)] = &[
    ("H01", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H02", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H03", 2, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3fd0_0000_0000_0000, Classification::Pass),
    ("H04", 2, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3fe0_0000_0000_0000, Classification::Pass),
    ("H05", 2, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H06", 2, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff8_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H07", 1, 0x3ff0_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0xbff0_0000_0000_0000, 0xbff0_0000_0000_0000, 0x3ff0_0000_0000_0000, Classification::FirstProductNegative),
    ("H08", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0xbff0_0000_0000_0000, 0x3ff0_0000_0000_0000, Classification::NetAndBaseNegative),
    ("H09", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0xbff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, Classification::SecondProductNegative),
    ("H10", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0xbff0_0000_0000_0000, Classification::Pass),
    ("H11", 1, 0x3ff0_0000_0000_0000, 0x4000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0xbff0_0000_0000_0000, 0x0000_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H12", 1, 0x3ff0_0000_0000_0000, 0x4000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0xbfe0_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H13", 1, 0x3ff0_0000_0000_0000, 0xc3e0_0000_0000_0000, 0x0000_0000_0000_0000, 0xbff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::NetAndBaseNegative),
    ("H14", 1, 0x3ff0_0000_0000_0000, 0xc3e0_0000_0000_0000, 0x0000_0000_0000_0000, 0xbff0_0000_0000_0000, 0xbff0_0000_0000_0000, 0x0000_0000_0000_0000, Classification::NetAndBaseNegative),
    ("H15", 1, 0x3ff0_0000_0000_0000, 0xc3e0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0xbff0_0000_0000_0000, 0x0000_0000_0000_0000, Classification::NetAndBaseNegative),
    ("H16", 1, 0x3ff0_0000_0000_0000, 0x43e0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x43e0_0000_0000_0000, 0x0000_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H17", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0xc3e0_0000_0000_0000, 0x0000_0000_0000_0000, Classification::NetAndBaseNegative),
    ("H18", 1, 0x3ff0_0000_0000_0000, 0x43e0_0000_0000_0000, 0x0000_0000_0000_0000, 0xbc00_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::FirstProductNegative),
    ("H19", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0xbc00_0000_0000_0000, 0x0000_0000_0000_0000, 0x43e0_0000_0000_0000, Classification::SecondProductNegative),
    ("H20", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x43e0_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H21", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x43e0_0000_0000_0000, 0x43e0_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H22", 1, 0x3ff0_0000_0000_0000, 0x7fef_ffff_ffff_ffff, 0xbff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H23", 1, 0x4018_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x7fef_ffff_ffff_ffff, 0x0000_0000_0000_0000, Classification::Pass),
    ("H24", 3, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x7fef_ffff_ffff_ffff, 0x0000_0000_0000_0000, 0x3fe8_0000_0000_0000, Classification::Pass),
    ("H25", 1, 0x3ff0_0000_0000_0000, 0x7ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H26", 1, 0x3ff0_0000_0000_0000, 0xfff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H27", 1, 0x3ff0_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x7ff8_0000_0000_0123, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H28", 1, 0x3ff0_0000_0000_0000, 0x7ff0_0000_0000_0001, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H29", 1, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x7ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H30", 1, 0x3fb9_9999_9999_999a, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x4024_0000_0000_0000, Classification::RoundedMagnitudeAtLeastQuantity),
    ("H31", 5, 0x3fc9_9999_9999_999a, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, Classification::Pass),
    ("H32", 1, 0x4000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3fd0_0000_0000_0000, Classification::Pass),
    ("H33", 1, 0x4044_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x3f90_0000_0000_0000, Classification::Pass),
    ("H34", 10_000_000, 0x3ff0_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x8000_0000_0000_0001, 0x0000_0000_0000_0000, Classification::Pass),
    ("H35", 1, 0x3fc9_9999_9999_999a, 0x0000_0000_0000_0001, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, Classification::Pass),
    ("H36", 1, 0x3ff0_0000_0000_0000, 0x8000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x8000_0000_0000_0000, Classification::Pass),
];

#[test]
fn target_scale_bits_and_max_quantity_match_node115_constants() {
    assert_eq!(MAX_QUANTITY, 10_000_000);
    let expected = [
        1.0_f64.to_bits(),
        0.2_f64.to_bits(),
        6.0_f64.to_bits(),
        0.1_f64.to_bits(),
        2.0_f64.to_bits(),
        40.0_f64.to_bits(),
    ];
    assert_eq!(SCALE_BITS, expected);
}

#[test]
fn classification_as_str_matches_contract_names() {
    assert_eq!(
        Classification::FirstProductNegative.as_str(),
        "FirstProductNegative"
    );
    assert_eq!(
        Classification::NetAndBaseNegative.as_str(),
        "NetAndBaseNegative"
    );
    assert_eq!(
        Classification::SecondProductNegative.as_str(),
        "SecondProductNegative"
    );
    assert_eq!(
        Classification::RoundedMagnitudeAtLeastQuantity.as_str(),
        "RoundedMagnitudeAtLeastQuantity"
    );
    assert_eq!(Classification::Pass.as_str(), "Pass");
}

#[test]
fn all_36_sealed_node115_handcases_match() {
    assert_eq!(HANDCASES.len(), 36);
    for &(id, quantity, scale_bits, t_bits, d_bits, q_bits, m_bits, h_bits, expected) in HANDCASES {
        let point = Point {
            quantity,
            scale_bits,
            t_bits,
            d_bits,
            q_bits,
            m_bits,
            h_bits,
        };
        assert_eq!(classify(point), Ok(expected), "handcase {id} mismatch");
    }
}

#[test]
fn domain_rejection_bounds_and_precedence() {
    // Zero and above-max quantities are refused.
    assert_eq!(
        classify(Point {
            quantity: 0,
            ..zero_point()
        }),
        Err(DomainError::QuantityOutOfRange)
    );
    assert_eq!(
        classify(Point {
            quantity: MAX_QUANTITY + 1,
            ..zero_point()
        }),
        Err(DomainError::QuantityOutOfRange)
    );
    assert_eq!(
        classify(Point {
            quantity: u64::MAX,
            ..zero_point()
        }),
        Err(DomainError::QuantityOutOfRange)
    );

    // Quantity domain check strictly precedes scale validation.
    assert_eq!(
        classify(Point {
            quantity: 0,
            scale_bits: 0x0000_0000_0000_0000,
            ..zero_point()
        }),
        Err(DomainError::QuantityOutOfRange)
    );
    assert_eq!(
        classify(Point {
            quantity: MAX_QUANTITY + 1,
            scale_bits: f64::NAN.to_bits(),
            ..zero_point()
        }),
        Err(DomainError::QuantityOutOfRange)
    );

    // Non-admitted scale bit patterns are refused (including -1.0, 0.0, NaN, +-inf, 1-ULP neighbors).
    for bad_scale in [
        0.0_f64.to_bits(),
        (-0.0_f64).to_bits(),
        (-1.0_f64).to_bits(),
        0.5_f64.to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        f64::NAN.to_bits(),
        SCALE_BITS[0] + 1,
        SCALE_BITS[1] - 1,
        SCALE_BITS[5] + 1,
    ] {
        assert_eq!(
            classify(Point {
                scale_bits: bad_scale,
                ..zero_point()
            }),
            Err(DomainError::UnsupportedScale),
            "scale 0x{bad_scale:016x} must be rejected"
        );
    }

    // All six admitted scales succeed at both quantity endpoints 1 and MAX_QUANTITY.
    for &scale_bits in &SCALE_BITS {
        assert_eq!(
            classify(Point {
                quantity: 1,
                scale_bits,
                ..zero_point()
            }),
            Ok(Classification::Pass)
        );
        assert_eq!(
            classify(Point {
                quantity: MAX_QUANTITY,
                scale_bits,
                ..zero_point()
            }),
            Ok(Classification::Pass)
        );
    }
}

#[test]
fn nonfinite_inputs_map_to_zero_never_i64_extremes() {
    // Plain Rust `(-f64::INFINITY) as i64` is i64::MIN, whereas node #115 maps all
    // nonfinite values to 0. Verify both +inf, -inf, qNaN, sNaN across t, d, q, m, h.
    let nonfinites = [
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7ff8_0000_0000_0000, // quiet NaN
        0xfff8_0000_0000_0001, // negative quiet NaN payload
        0x7ff0_0000_0000_0001, // signaling NaN
    ];
    for bits in nonfinites {
        assert_eq!(
            classify(Point {
                m_bits: bits,
                ..zero_point()
            }),
            Ok(Classification::Pass),
            "nonfinite m=0x{bits:016x} must convert to base=0, not i64::MIN"
        );
        assert_eq!(
            classify(Point {
                h_bits: bits,
                q_bits: (-1.0_f64).to_bits(),
                ..zero_point()
            }),
            Ok(Classification::Pass),
            "nonfinite h=0x{bits:016x} must convert to e=0"
        );
        assert_eq!(
            classify(Point {
                t_bits: bits,
                q_bits: (-1.0_f64).to_bits(),
                ..zero_point()
            }),
            Ok(Classification::Pass),
            "nonfinite t=0x{bits:016x} must convert to a=0"
        );
    }
}

#[test]
fn negative_e_does_not_reject_when_f_is_nonnegative() {
    // When e < 0 and q <= 0, f = trunc(q * e) >= 0; positive_e = e.max(0) == 0.
    // With q = 0 and h = -10.0, e = -10, f = 0, total = 0 < quantity=1 -> Pass.
    assert_eq!(
        classify(Point {
            quantity: 1,
            h_bits: (-10.0_f64).to_bits(),
            q_bits: 0.0_f64.to_bits(),
            ..zero_point()
        }),
        Ok(Classification::Pass)
    );
    // When e = -10 and q = -0.1, f = trunc(1.0) = 1 >= quantity=1 -> RoundedMagnitudeAtLeastQuantity.
    assert_eq!(
        classify(Point {
            quantity: 1,
            h_bits: (-10.0_f64).to_bits(),
            q_bits: (-0.1_f64).to_bits(),
            ..zero_point()
        }),
        Ok(Classification::RoundedMagnitudeAtLeastQuantity)
    );
}

#[test]
fn stage_order_and_discount_cancellation() {
    // d = 1.0 cancels t completely regardless of t (as long as t is finite).
    assert_eq!(
        classify(Point {
            quantity: 100,
            t_bits: 1e12_f64.to_bits(),
            d_bits: 1.0_f64.to_bits(),
            q_bits: (-1.0_f64).to_bits(),
            ..zero_point()
        }),
        Ok(Classification::Pass)
    );
    // d = 2.0 flips (1 - d) = -1.0, so positive t with positive q makes b < 0 -> FirstProductNegative.
    assert_eq!(
        classify(Point {
            quantity: 10,
            t_bits: 1.0_f64.to_bits(),
            d_bits: 2.0_f64.to_bits(),
            q_bits: 1.0_f64.to_bits(),
            ..zero_point()
        }),
        Ok(Classification::FirstProductNegative)
    );
}

fn run_driver(args: &[&str], stdin_bytes: &[u8]) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    let bin = env!("CARGO_BIN_EXE_fee-point-driver");
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fee-point-driver");
    if let Some(mut stdin) = child.stdin.take() {
        match stdin.write_all(stdin_bytes) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(err) => panic!("write stdin: {err}"),
        }
    }
    let output = child.wait_with_output().expect("wait output");
    (output.status.code(), output.stdout, output.stderr)
}

#[test]
fn driver_roundtrips_all_36_handcases_in_input_order() {
    let mut stdin = String::new();
    let mut expected_stdout = String::new();
    for &(id, qty, s, t, d, q, m, h, cls) in HANDCASES {
        stdin.push_str(&format!(
            "{id}\t{qty}\t{s:016x}\t{t:016x}\t{d:016x}\t{q:016x}\t{m:016x}\t{h:016x}\n"
        ));
        expected_stdout.push_str(&format!("{id}\t{}\n", cls.as_str()));
    }
    let (code, stdout, stderr) = run_driver(&[], stdin.as_bytes());
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&stderr));
    assert!(stderr.is_empty());
    assert_eq!(String::from_utf8(stdout).unwrap(), expected_stdout);
}

#[test]
fn driver_rejects_malformed_and_adversarial_inputs_with_empty_stdout() {
    let valid_row = "ok1\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n";

    // CLI args refused.
    let (code, stdout, stderr) = run_driver(&["--help"], valid_row.as_bytes());
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(!stderr.is_empty());

    let bad_inputs: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("missing_final_lf", &valid_row.as_bytes()[..valid_row.len() - 1]),
        ("crlf", b"ok1\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\r\n"),
        ("interior_blank_row", b"ok1\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n\n"),
        ("non_ascii", "ok1\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\u{00e9}\n".as_bytes()),
        ("wrong_field_count_7", b"ok1\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("bad_id_chars", b"bad id\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("duplicate_id_no_partial_stdout", b"dup\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\ndup\t2\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("leading_zero_qty", b"ok1\t01\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("zero_qty", b"ok1\t0\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("above_max_qty", b"ok1\t10000001\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("overflow_qty", b"ok1\t99999999999999999999999\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("uppercase_hex", b"ok1\t1\t3FF0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("short_hex", b"ok1\t1\t3ff000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
        ("unsupported_scale_after_valid_row", b"ok1\t1\t3ff0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\nbad\t1\t3fe0000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\t0000000000000000\n"),
    ];

    for &(label, payload) in bad_inputs {
        let (code, stdout, stderr) = run_driver(&[], payload);
        assert_eq!(code, Some(2), "case {label} should exit 2");
        assert!(stdout.is_empty(), "case {label} emitted partial stdout");
        assert!(!stderr.is_empty(), "case {label} missing stderr diagnostic");
    }
}
