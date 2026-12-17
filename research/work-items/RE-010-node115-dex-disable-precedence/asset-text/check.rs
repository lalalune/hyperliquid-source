use dex_registry::registry::{asset::*, decimal::parse_value, Pdi};
use std::io::{self, BufRead};

fn pack(words: [u32; 4]) -> [u8; 16] {
    words.map(u32::to_le_bytes).concat().try_into().unwrap()
}
fn exact(text: &str) -> Option<[u8; 16]> {
    let d = rust_decimal::Decimal::from_str_exact(text).ok()?.unpack();
    Some(pack([
        (d.scale << 16) | (u32::from(d.negative) << 31),
        d.hi,
        d.lo,
        d.mid,
    ]))
}
fn binary(bits: u64) -> Option<[u8; 16]> {
    node115_f64_decimal::from_f64_bits(bits).map(|d| pack(d.words()))
}
fn main() {
    kernel_cases();
    let mut counts = [0; 4];
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let f: Vec<_> = line.split('\t').collect();
        let bits = u64::from_str_radix(&f[3][2..], 16).unwrap();
        let text = if f[2] == "1" {
            "?".to_string()
        } else {
            format!("{:?}", f64::from_bits(bits))
        };
        let expected = if f[4] == "ok" {
            Ok(std::array::from_fn(|i| {
                u8::from_str_radix(&f[5][2 * i..2 * i + 2], 16).unwrap()
            }))
        } else {
            Err(0xb0u16)
        };
        let direct = f[1] == "6";
        let result = parse_value(
            &text,
            |_| if direct { expected.ok() } else { None },
            |value| {
                assert!(!direct);
                assert_eq!(value, bits);
                assert!(f64::from_bits(value).is_finite() && f64::from_bits(value) != 0.);
                binary(value)
            },
        );
        assert_eq!(result, expected, "{line}");
        counts[if direct {
            0
        } else if f[2] == "1" {
            1
        } else if result.is_ok() {
            2
        } else {
            3
        }] += 1;
        println!("{} {:?}", f[0], result);
    }
    assert_eq!(counts.iter().sum::<usize>(), 177);
    println!("direct passthrough, parse error, fallback ok, fallback error {counts:?}");

    let mut m = AssetMetadata {
        pdi: Pdi(2),
        records: vec![],
    };
    let mut mutations = [0; 2];
    for line in std::fs::read_to_string(
        "research/work-items/l1-shared-decimal-amount-scaler-115/scaler_cases.tsv",
    )
    .unwrap()
    .lines()
    .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        let digits: u8 = f[6].parse().unwrap();
        if digits > 6 || f[5] != "2" {
            continue;
        }
        let flags = u32::from_str_radix(&f[1][2..], 16).unwrap();
        let parts: [u32; 3] = std::array::from_fn(|i| f[2 + i].parse().unwrap());
        let coefficient =
            (u128::from(parts[0]) << 64) | (u128::from(parts[2]) << 32) | u128::from(parts[1]);
        let scale = ((flags >> 16) & 255) as usize;
        let mut t = format!("{coefficient:0width$}", width = scale + 1);
        if scale > 0 {
            t.insert(t.len() - scale, '.');
        }
        if flags >> 31 != 0 {
            t.insert(0, '-');
        }
        let bytes = exact(&t).unwrap();
        if coefficient != 0 {
            assert_eq!(bytes, pack([flags, parts[0], parts[1], parts[2]]));
        }
        let n = m.records.len();
        let record = AssetRecord {
            name: n.to_le_bytes().to_vec(),
            key: 0,
            flag: 0,
            decimals: 6 - digits,
        };
        let r = m.register_text(record, &t, |_| unreachable!(), exact, |_| panic!());
        let expected = f[8]
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0)
            .map(|v| [20000 + n as u64, v])
            .ok_or(AssetFailure::RolledBack);
        assert_eq!(r, expected, "{line}");
        assert_eq!(m.records.len(), n + usize::from(r.is_ok()));
        let mut wrong = bytes;
        wrong[4..].rotate_left(4);
        mutations[0] += usize::from(wrong != bytes);
        mutations[1] += usize::from(parse_value(&t, |_| None, binary) != Ok(bytes));
        println!("{t} {digits} {r:?}");
    }
    assert_eq!(m.records.len(), 158);
    assert!(mutations.iter().all(|&x| x > 0));
    println!(
        "retained={} altered payloads [serialized order, forced float]={mutations:?}",
        m.records.len()
    );
    for (text, decimals, expect) in [
        ("4.25e-1", 4, Ok(42)),
        ("4.35e-1", 4, Ok(44)),
        ("5e-3", 4, Err(0x152)),
        ("1e-4", 2, Ok(1)),
        ("1e-5", 1, Ok(1)),
        ("1e-999", 0, Err(0x152)),
        ("1e29", 6, Err(0xb0)),
        ("NaN", 0, Err(0xb0)),
        ("inf", 1, Err(0xb0)),
        ("?", 4, Err(0xb0)),
        ("9223372036854775806", 6, Ok(9223372036854775806)),
        ("9223372036854775807", 6, Err(0x152)),
        ("9007199254740993", 6, Ok(9007199254740993)),
    ] {
        let n = m.records.len();
        let record = AssetRecord {
            name: n.to_le_bytes().to_vec(),
            key: 0,
            flag: 0,
            decimals,
        };
        let r = m
            .register_text(record, text, |_| unreachable!(), exact, binary)
            .map(|pair| pair[1])
            .map_err(|e| e.tag(|x| *x));
        assert_eq!(r, expect, "{text}");
        assert_eq!(m.records.len(), n + usize::from(r.is_ok()));
        println!("{text} {decimals} {r:?}");
    }
}

fn kernel_cases() {
    let mut counts = [0; 2];
    let mut natural = 0;
    for line in
        std::fs::read_to_string("research/work-items/l1-shared-f64-to-decimal-115/kernel_cases.tsv")
            .unwrap()
            .lines()
            .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        if f[6] != "1" || f[7] != "1" || f[3] != "0" {
            continue;
        }
        let m = f[1].parse::<u64>().unwrap() | (f[2].parse::<u64>().unwrap() << 32);
        let e = f[4].parse::<i32>().unwrap();
        let hidden = 1 << 52;
        let magnitude = if (hidden..2 * hidden).contains(&m) && (-1074..=971).contains(&e) {
            ((e + 1075) as u64) << 52 | (m - hidden)
        } else if e == -1074 && (1..hidden).contains(&m) {
            m
        } else {
            continue;
        };
        let bits = magnitude | (u64::from(f[5] == "0") << 63);
        let text = format!("{:e}", f64::from_bits(bits));
        let expected = if f[8] == "ok" {
            let low = f[11].parse::<u64>().unwrap();
            Ok(pack([
                u32::from_str_radix(&f[9][2..], 16).unwrap(),
                f[10].parse().unwrap(),
                low as u32,
                (low >> 32) as u32,
            ]))
        } else {
            Err(0xb0u16)
        };
        let actual = parse_value(
            &text,
            |_| None,
            |b| {
                assert_eq!(b, bits);
                binary(b)
            },
        );
        assert_eq!(actual, expected, "{line}");
        if exact(&text).is_none() {
            natural += 1;
            assert_eq!(parse_value(&text, exact, binary), expected);
        }
        counts[usize::from(actual.is_err())] += 1;
        println!("{text} {actual:?}");
    }
    assert_eq!(counts, [253, 50]);
    println!("kernel successes and refusals {counts:?} natural fallback {natural}");
}
