//! Compare complete files from every direct and rolling writer.
use super::*;
use payload::cases::{height, key, row};
use std::fmt::Write;
use std::fs;

const DATE: &str = "2025-12-31T23:59:59.999";
fn quoted(key: &[u8; 32]) -> String {
    let mut text = String::from("\"0x");
    for value in key {
        write!(text, "{value:02x}").unwrap();
    }
    text.push('"');
    text
}
pub fn exercise() {
    retain();
    let now: NaiveDateTime = DATE.parse().unwrap();
    let files = ["height", "transaction", "clock", "block"];
    let mut lines = files.map(|key| Liner::new(format!("{key}.jsonl")));
    let mut rollers = files.map(|key| Writer {
        prefix: key.into(),
        rest: [0; 6],
        liner: Some(Liner::new("unused".to_string())),
        date: chrono::NaiveDate::MIN,
        last: now,
        hour: None,
        flushed: false,
    });
    let mut expected: [String; 4] = Default::default();
    for n in (0..256).chain([3, 3, 2, 1, 0]) {
        let height = height(n);
        let index = if n == 0 { 0 } else { (257 - n) as u64 };
        let pos = Lookup::new(height, index);
        let block = row(n, false);
        let alt = row(n, true);
        let (pair, body) = payload::parts(&pos, &block).unwrap();
        assert_eq!(body, serde_json::to_vec(&alt).unwrap());
        let key = key(n);
        let literal = quoted(&key);
        let wanted = format!(r#"{{"blockNumber":{height},"index":{index}}}"#);
        assert_eq!(pair, wanted.as_bytes());
        let arm = std::str::from_utf8(&body).unwrap();
        let a = (Key(key), (), &height);
        let b = (Key(key), (), &pos);
        let c = (now, &block);
        let d = ((), height, &block);
        by_block(&mut lines[0], &now, &a);
        by_tx(&mut lines[1], &now, &b);
        daily(&mut lines[2], &now, &c);
        by_height(&mut lines[3], &now, &d);
        write_by_block(&mut rollers[0], now, &a);
        write_by_tx(&mut rollers[1], now, &b);
        write_daily(&mut rollers[2], now, &c);
        write_by_height(&mut rollers[3], now, &d);
        writeln!(expected[0], "[{literal},null,{height}]").unwrap();
        writeln!(expected[1], "[{literal},null,{wanted}]").unwrap();
        writeln!(expected[2], "[\"{DATE}\",{arm}]").unwrap();
        writeln!(expected[3], "[null,{height},{arm}]").unwrap();
    }
    drop(lines);
    drop(rollers);
    for (file, want) in files.iter().zip(expected) {
        let actual = fs::read(format!("{file}.jsonl")).unwrap();
        let rolled = fs::read(format!("{file}/2025-12-31")).unwrap();
        assert_eq!(actual.len(), want.len());
        assert_eq!(
            actual.iter().zip(want.as_bytes()).position(|(a, b)| a != b),
            None
        );
        assert_eq!(actual, rolled);
        println!(
            "{file} lines {} bytes {}",
            want.lines().count(),
            actual.len()
        );
    }
}
