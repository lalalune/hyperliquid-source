//! RE-004 #3908: replay the #115 emulation of a spot amount from wire text to
//! token units (0x43099f0 then 0x421e9d0) against the Rust stages that hl-node
//! links: `HandlerContext::decimal` and `l1_shared::decimal_scaler`.
//! Vectors: research/work-items/RE-004-i3908-spot-amount-text-to-units/vectors.tsv.
use action_dispatch::selection::{DispatchError, HandlerContext};
use l1_shared::decimal_scaler::{scale_decimal_to_u64, Decimal96, ScalerMode, TAG_SCALER_REFUSED};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-004-i3908-spot-amount-text-to-units/vectors.tsv"
);

fn word(s: &str) -> u32 {
    u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn text_of(hex: &str) -> String {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

struct Row {
    text: String,
    parse: String,
    words: Option<[u32; 4]>,
    mode: u8,
    digits: u8,
    scaled: String,
    touches: u32,
}

fn rows() -> Vec<Row> {
    VECTORS
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 10, "{line}");
            let ok = f[1] == "ok";
            Row {
                text: text_of(f[0]),
                parse: f[1].to_string(),
                words: ok.then(|| [word(f[2]), word(f[3]), word(f[4]), word(f[5])]),
                mode: if ok { f[6].parse().unwrap() } else { 0 },
                digits: if ok { f[7].parse().unwrap() } else { 0 },
                scaled: f[8].to_string(),
                touches: if ok { f[9].parse().unwrap() } else { 0 },
            }
        })
        .collect()
}

/// Native storage order of the 16 bytes at +4: flags, high, low, middle.
fn expected_decimal(w: [u32; 4]) -> Decimal96 {
    let [flags, hi, lo, mid] = w;
    Decimal96 {
        negative: flags >> 31 == 1,
        scale: (flags >> 16 & 0xff) as u8,
        mantissa: (hi as u128) << 64 | (mid as u128) << 32 | lo as u128,
    }
}

#[test]
fn parse_stage_matches_0x43099f0() {
    let rows = rows();
    let (mut accepted, mut refused) = (0, 0);
    let mut last = String::new();
    for row in &rows {
        if row.text == last && row.parse == "ok" {
            continue;
        }
        last = row.text.clone();
        let got = HandlerContext::decimal(&row.text);
        match row.words {
            Some(w) => {
                assert_eq!(got, Ok(expected_decimal(w)), "text {:?}", row.text);
                accepted += 1;
            }
            None => {
                assert_eq!(row.parse, "err:0xb0", "text {:?}", row.text);
                assert_eq!(got, Err(DispatchError::Rejected(0xb0)), "text {:?}", row.text);
                refused += 1;
            }
        }
    }
    assert_eq!((accepted, refused), (227, 24));
}

#[test]
fn scale_stage_matches_0x421e9d0_on_parsed_values() {
    let mut checked = 0;
    for row in rows().iter().filter(|r| r.words.is_some()) {
        let dec = HandlerContext::decimal(&row.text).unwrap();
        let got = scale_decimal_to_u64(dec, ScalerMode::from_byte(row.mode), row.digits);
        let ctx = (&row.text, row.mode, row.digits);
        match row.scaled.strip_prefix("ok:") {
            Some(v) => {
                let out = got.unwrap_or_else(|e| panic!("{ctx:?}: Rust refused {e:#x}"));
                assert_eq!(out.value, v.parse::<u64>().unwrap(), "{ctx:?}");
                assert_eq!(out.touched_lazy_global, row.touches == 1, "{ctx:?}");
            }
            None => {
                assert_eq!(row.scaled, "err", "{ctx:?}");
                assert_eq!(got, Err(TAG_SCALER_REFUSED), "{ctx:?}");
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 2270);
}

/// Source form of 0x43099f0: `from_str_exact`, else the f64 parse and
/// `Decimal::from_f64` (excess bits removed). It agrees on every vector; three
/// simplifications (no fallback, the lenient parser, `from_f64_retain`) do not.
#[test]
fn source_form_agrees_and_simplifications_disagree() {
    use rust_decimal::prelude::FromPrimitive;
    use rust_decimal::Decimal;
    let rows = rows();
    let model = |text: &str, form: u8| -> Option<Decimal96> {
        let fallback = |f: f64| match form {
            3 => Decimal::from_f64_retain(f),
            _ => Decimal::from_f64(f),
        };
        let d = match form {
            1 => Decimal::from_str_exact(text).ok()?,
            2 => text.parse::<Decimal>().ok()?,
            _ => match Decimal::from_str_exact(text) {
                Ok(d) => d,
                Err(_) => fallback(text.parse::<f64>().ok()?)?,
            },
        };
        Some(Decimal96 {
            negative: d.is_sign_negative(),
            scale: d.scale() as u8,
            mantissa: d.mantissa().unsigned_abs(),
        })
    };
    let once: Vec<&Row> = rows
        .iter()
        .filter(|r| r.mode == 0 && r.digits == 0 || r.words.is_none())
        .collect();
    assert_eq!(once.len(), 251);
    let differing = |form| {
        once.iter()
            .filter(|r| model(&r.text, form) != r.words.map(expected_decimal))
            .count()
    };
    assert_eq!(differing(0), 0, "source form");
    for form in 1..=3 {
        let n = differing(form);
        println!("simplification {form}: {n} of 251 texts differ from #115");
        assert!(n > 0, "simplification {form} agrees with #115");
    }
}

const BALANCES: &str = include_str!(
    "../../../research/work-items/RE-004-i3908-spot-amount-text-to-units/balances.tsv"
);

/// Stage 3: every unit amount the scaler accepted, credited and debited through
/// 0x3bfa910 from ten starting balances, against `SpotBalance::apply_delta`.
/// The emulation serves the notional scaler 0x434f660 with q * 3 below 2^62 and
/// nothing above; the same stand-in is passed here.
#[test]
fn stored_balance_stage_matches_0x3bfa910() {
    use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouseError};
    const HOLD_ALERT: &str = "0x6487478";
    const TOTAL_ALERT: &str = "0x6487460";
    let units_seen: std::collections::BTreeSet<u64> = rows()
        .iter()
        .filter_map(|r| r.scaled.strip_prefix("ok:").map(|v| v.parse().unwrap()))
        .collect();
    let (mut rows_checked, mut panics) = (0, 0);
    let mut units_used = std::collections::BTreeSet::new();
    for line in BALANCES.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let n = |i: usize| f[i].parse::<u64>().unwrap();
        let (units, token, debit, px) = (n(0), n(1) as usize, n(2) == 1, n(3));
        let mut bal = SpotBalance { total: n(4), hold: n(5), entry_ntl: n(6) };
        units_used.insert(units);
        let got = bal.apply_delta(token, debit, units, px != 0, |q| {
            (q < 1 << 62).then(|| q * 3)
        });
        let ctx = line;
        if f[7] == "panic" {
            assert!(matches!(got, Err(SpotClearinghouseError::InsufficientBalance { .. })), "{ctx}");
            panics += 1;
        } else {
            let out = got.unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
            let expect: Vec<u64> = f[7].split(',').map(|v| v.parse().unwrap()).collect();
            assert_eq!([bal.total, bal.hold, bal.entry_ntl], expect[..], "{ctx}");
            let alerts: Vec<&str> = if f[8] == "-" { vec![] } else { f[8].split(',').collect() };
            assert_eq!(out.hold_underflow_clamped, alerts.contains(&HOLD_ALERT), "{ctx}");
            assert_eq!(out.total_overflow_saturated, alerts.contains(&TOTAL_ALERT), "{ctx}");
            assert_eq!(alerts.len(), out.hold_underflow_clamped as usize + out.total_overflow_saturated as usize, "{ctx}");
            // A credit notes the holder once; a debit never does.
            assert_eq!(f[9], if debit { "0" } else { "1" }, "{ctx}");
        }
        rows_checked += 1;
    }
    assert_eq!(units_used, units_seen, "stage 3 starts from every accepted stage-2 amount");
    assert_eq!((rows_checked, panics), (21176, 3116));
}
