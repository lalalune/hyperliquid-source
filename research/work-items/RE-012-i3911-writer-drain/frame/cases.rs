#[cfg(test)]
mod tests {
    use super::*;

    fn stamp() -> Stamp {
        chrono::NaiveDate::from_ymd_opt(2026, 12, 17)
            .unwrap()
            .and_hms_milli_opt(23, 59, 59, 123)
            .unwrap()
    }

    fn delay() -> Delay {
        Delay {
            count: 3,
            total_seconds: 0.75,
            max_seconds: 0.5,
        }
    }

    #[test]
    fn timestamp_and_lf_boundary() {
        // At 0x4774709 equality takes the reserve branch before LF.
        let head = r#"["2026-12-17T23:59:59.123",[[""#;
        let tail = r#"",{"n":3,"total":0.75,"max":0.5}]]]"#;
        for n in [127, 128, 129] {
            let key = "x".repeat(n - head.len() - tail.len());
            let pairs = VecDeque::from([(key.clone(), delay())]);
            let mut line = serde_json::to_string(&Event(stamp(), Table::Small(pairs))).unwrap();
            assert_eq!(line.len(), n);
            let before = line.capacity();
            assert_eq!(before, if n <= 128 { 128 } else { 256 });
            line.push('\n');
            assert_eq!(line.capacity() > before, n == 128);
            assert_eq!(line, format!("{head}{key}{tail}\n"));
        }
    }

    #[test]
    fn tree_uses_the_same_pairs() {
        let rows: BTreeMap<_, _> = (0..65)
            .rev()
            .map(|i| (format!("{i:02}"), delay()))
            .collect();
        let encoded = serde_json::to_string(&Event(stamp(), Table::Large(rows))).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed[0], "2026-12-17T23:59:59.123");
        assert_eq!(parsed[1].as_array().unwrap().len(), 65);
        for i in 0..65 {
            assert_eq!(parsed[1][i][0], format!("{i:02}"));
            assert_eq!(parsed[1][i][1]["n"], 3);
        }
    }
}
