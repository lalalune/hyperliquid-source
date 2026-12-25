use node115_hip3_disabled_record::{Mode, Record, encode};

#[test]
fn packed_inputs_match_wire_vectors() {
    let mut total = 0;
    for line in include_str!("reference-vectors.txt").lines().skip(1) {
        let v: Vec<_> = line.split_whitespace().collect();
        let mut bytes = v[3].parse::<u64>().unwrap().to_le_bytes().to_vec();
        for i in [4, 8] {
            let year = v[i].parse::<i32>().unwrap();
            let leap = year % 400 == 0 || (year % 4 == 0 && year % 100 != 0);
            let word = year * 8192
                + v[i + 1].parse::<i32>().unwrap() * 16
                + if leap { 0 } else { 8 }
                + total % 8;
            bytes.extend(word.to_le_bytes());
            for field in &v[i + 2..i + 4] {
                bytes.extend(field.parse::<u32>().unwrap().to_le_bytes());
            }
        }
        bytes.extend([v[1].parse::<u8>().unwrap(), v[2].parse().unwrap()]);
        let record = Record::from_native_prefix(&bytes).unwrap();
        let mode = if v[0] == "0" { Mode::Array } else { Mode::Map };
        let wire = encode(record, mode);
        let expected: Vec<_> = v[12]
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(core::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(wire.as_bytes(), expected, "row {total}");
        total += 1;
    }
    assert_eq!(total, 3520);
}

#[test]
fn prefix_bounds_and_invalid_fields() {
    let mut good = [0; 40];
    good[8] = 16;
    good[20] = 16;
    good[34..].fill(255);
    for n in 0..=40 {
        assert_eq!(Record::from_native_prefix(&good[..n]).is_some(), n >= 34);
    }
    for (pos, limit) in [(32, 4), (33, 2)] {
        for value in 0..=255 {
            let mut row = good;
            row[pos] = value;
            assert_eq!(Record::from_native_prefix(&row).is_some(), value < limit);
        }
    }
    for base in [8, 20] {
        for (offset, value) in [
            (0, 0u32),
            (0, 24),
            (0, 367 << 4),
            (4, 86400),
            (8, 1_000_000_000),
            (8, 2_000_000_000),
        ] {
            let mut row = good;
            row[base + offset..base + offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(Record::from_native_prefix(&row).is_none());
        }
    }
}
