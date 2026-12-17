//! Replays the vectors that
//! research/work-items/RE-004-node115-spot-twap-view-units/verify.py
//! interprets instruction by instruction from the #115 bodies 0x2a80cb0 and
//! 0x2a81550. Trigger rows run through `indexed::batch_output`. Running rows
//! run through `side_two_scalars`, and their key through `batch_asset_key`,
//! because 0x2a81550 builds its key with the same sequence as 0x2a80cb0.

use node115_spot_scalar_conversions::indexed::{BatchError, LinkTable, LookupError, batch_output};
use node115_spot_scalar_conversions::{
    AssetLinks, Decimals, Stop, batch_asset_key, side_two_scalars,
};

const VECTORS: &str = include_str!("view_vectors.tsv");
const USER: [u8; 20] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44,
];
/// Longest pair table built. The models read the pair count only as
/// `pair < len`, so an in-bounds pair at or past this length runs as pair 0.
/// Its key is then checked only when an outcome makes the key independent of
/// the pair index; verify.py checks the rest.
const BUILT: u64 = 4096;

fn bits(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn word(bytes: &mut [u8; 64], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// A tag 418 record of the route `batch_asset_key` and `batch_output` accept.
fn record(pair: u64) -> [u8; 64] {
    let mut bytes = [0; 64];
    bytes[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
    word(&mut bytes, 24, pair);
    bytes
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Want {
    Normal,
    Pair,
    Token,
    Decimal,
}

#[test]
fn matches_interpreted_native_views() {
    let (mut rows, mut stops, mut keys) = (0, 0, 0);
    for line in VECTORS.lines().skip(1) {
        let c: Vec<&str> = line.split('\t').collect();
        let n = |i: usize| c[i].parse::<u64>().unwrap();
        let (pair, npairs, base, quote) = (n(1), n(2), n(3), n(4));
        let tokens: Vec<Decimals> = (0..n(5))
            .map(|i| Decimals {
                field_48: if i == base { n(6) as u8 } else { 0x66 },
                field_49: if i == quote { n(7) as u8 } else { 0x77 },
            })
            .collect();
        // The interpreter stubs 0x3c087b0 with (value, side byte); a byte of
        // 2 or more means no outcome. Singleton tables give the same result.
        let outcome = (n(8) < 2).then_some((n(9), n(8) == 1));
        let token_rows: Vec<[u64; 2]> = outcome.map(|(v, _)| [base, v]).into_iter().collect();
        let side_rows: Vec<[u64; 3]> = outcome
            .map(|(v, side)| {
                if side {
                    [v, base ^ 1, base]
                } else {
                    [v, base, base ^ 1]
                }
            })
            .into_iter()
            .collect();
        let links = AssetLinks {
            token: token_rows.first().copied(),
            sides: side_rows.first().copied(),
        };
        let len = npairs.min(BUILT);
        let call_pair = if pair < len || pair >= npairs {
            pair.min(BUILT)
        } else {
            0
        };
        let mut pairs = vec![[0; 2]; len as usize];
        if call_pair < len {
            pairs[call_pair as usize] = [base, quote];
        }
        let mut key_ok = |key: &str| {
            if call_pair == pair || outcome.is_some() {
                keys += 1;
                assert_eq!(key, c[18], "{line}");
            }
        };
        let raw = n(16).to_le_bytes();
        let flags = [raw[0], raw[1], raw[2]];
        let want = match (c[17], c[18]) {
            ("panic", "token") => Want::Token,
            ("panic", "sub") => Want::Decimal,
            ("panic", args) => {
                assert_eq!(args, format!("pair:{pair}:{npairs}"), "{line}");
                Want::Pair
            }
            _ => Want::Normal,
        };
        rows += 1;
        stops += usize::from(want != Want::Normal);
        if n(0) == 0 {
            // State S fields at their record offsets (copies 0x2d36df5..0x2d36e27).
            let mut input = record(call_pair);
            word(&mut input, 8, n(13));
            input[16] = u8::try_from(n(14)).unwrap();
            word(&mut input, 32, n(10));
            word(&mut input, 40, n(11));
            word(&mut input, 48, n(12));
            input[56..59].copy_from_slice(&flags);
            let token_table = LinkTable {
                rows: &token_rows,
                seeds: [0; 2],
                controls: &[],
                buckets: &[],
            };
            let side_table = LinkTable {
                rows: &side_rows,
                seeds: [0; 2],
                controls: &[],
                buckets: &[],
            };
            let got = batch_output(
                &input,
                &pairs,
                &tokens,
                &token_table,
                &side_table,
                [0; 3],
                USER,
            );
            let stop = match want {
                Want::Pair => BatchError::Lookup(LookupError::PairIndex),
                Want::Token => BatchError::Scalar(Stop::TokenIndex),
                Want::Decimal => BatchError::Scalar(Stop::DecimalScale),
                Want::Normal => {
                    let out = got.unwrap_or_else(|e| panic!("{line}: {e:?}"));
                    let out = out.expect(line);
                    key_ok(&out.key);
                    let q = &out.scalars;
                    assert_eq!(q.second_present, c[19] == "1", "{line}");
                    let second = if q.second_present { bits(c[20]) } else { 0 };
                    assert_eq!(q.second_price.to_bits(), second, "{line}");
                    assert_eq!(q.amount.to_bits(), bits(c[21]), "{line}");
                    let (first, side) = c[22].split_once(':').unwrap();
                    assert_eq!(
                        (q.first_price.to_bits(), q.side),
                        (bits(first), u8::from(side == "1")),
                        "{line}"
                    );
                    assert_eq!((c[23], q.interval), ("-", n(24)), "{line}");
                    assert_eq!(
                        (out.reserved, out.context, out.flags),
                        ([0; 16], USER, [flags[2], flags[0], flags[1]])
                    );
                    continue;
                }
            };
            assert_eq!(got, Err(stop), "{line}");
        } else {
            // State T: pair, lots, seconds, price, flag word, stamp, executed.
            let mut input = [0; 64];
            word(&mut input, 0, call_pair);
            word(&mut input, 8, n(10));
            word(&mut input, 16, n(11));
            word(&mut input, 24, n(12));
            word(&mut input, 32, n(16));
            word(&mut input, 40, n(15));
            word(&mut input, 48, n(13));
            word(&mut input, 56, n(14));
            let got = side_two_scalars(&input, &pairs, &tokens);
            let stop = match want {
                Want::Pair => Stop::PairIndex,
                Want::Token => Stop::TokenIndex,
                Want::Decimal => Stop::DecimalScale,
                Want::Normal => {
                    let q = got.unwrap_or_else(|e| panic!("{line}: {e:?}"));
                    let key = batch_asset_key(&record(call_pair), &pairs, links);
                    key_ok(&key.unwrap().unwrap());
                    let price = (c[19] == "1").then(|| bits(c[20]));
                    assert_eq!(q.price.map(f64::to_bits), price, "{line}");
                    assert_eq!(q.amount.to_bits(), bits(c[21]), "{line}");
                    let (amount, notional) = c[23].split_once(':').unwrap();
                    assert_eq!(
                        (
                            c[22],
                            q.additional_amount.to_bits(),
                            q.fixed_eight.to_bits()
                        ),
                        ("-", bits(amount), bits(notional)),
                        "{line}"
                    );
                    assert_eq!(q.interval, n(24), "{line}");
                    continue;
                }
            };
            assert_eq!(got, Err(stop), "{line}");
        }
    }
    assert!(rows > 2_000, "{rows} rows");
    assert!(stops > 100 && stops < rows - 1_000, "{stops} stops");
    assert_eq!(keys, 1_293);
}

#[test]
fn stored_durations_round_trip() {
    let pairs = [[0, 0]];
    let tokens = [Decimals {
        field_48: 0,
        field_49: 0,
    }];
    let interval = |seconds: f64| {
        let mut input = [0; 64];
        word(&mut input, 16, seconds.to_bits());
        side_two_scalars(&input, &pairs, &tokens).unwrap().interval
    };
    // The accepted record stores minutes * 60.0 (RE-004-node115-spot-amount-caller).
    for minutes in 0..=10_081u64 {
        assert_eq!(interval(minutes as f64 * 60.0), minutes);
    }
    for seconds in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, f64::MAX, -30.0] {
        assert_eq!(interval(seconds), 0, "{seconds}");
    }
    assert_eq!(interval(1e17), u64::MAX / 60_000);
}
