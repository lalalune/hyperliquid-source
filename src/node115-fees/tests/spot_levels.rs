use node115_fees::{spot_books::Book, spot_levels::LevelError};

fn put(bytes: &mut [u8], at: usize, x: u64) {
    bytes[at..at + 8].copy_from_slice(&x.to_le_bytes());
}

#[test]
fn first_keys() {
    for left in 0..12u64 {
        for right in 0..12u64 {
            let mut record = [0; 288];
            let mut expected = [0; 2];
            let mut nodes = vec![[0u8; 1520]; 20];
            for (side, mode) in [left, right].into_iter().enumerate() {
                let base = side * 10;
                let ptr = base as u64 + 1;
                let key = [0, -19, 37, i64::MIN, 99_999_999]
                    [(left + right * 2 + side as u64) as usize % 5]
                    as u64;
                if !matches!(mode, 0 | 7 | 8) {
                    expected[side] = key as i64;
                }
                let header = match mode {
                    0 => [0, 0, 0, 0],
                    1..=6 => {
                        let pos = [0, 0, 3, 4, 5, 7, 2][mode as usize];
                        for j in 0..4 {
                            put(
                                &mut nodes[base],
                                j * 136,
                                if j == pos % 4 { key } else { 12345 },
                            );
                        }
                        [4, ptr, pos as u64, [0, 1, 4, 2, 3, 1, 2][mode as usize]]
                    }
                    7 => [1 << 63, 0, 0, 0],
                    8 => [1 << 63, ptr, 0, 0],
                    _ => {
                        let depth = [0, 1, 2][mode as usize - 9];
                        for j in 0..=depth {
                            let node = &mut nodes[base + j];
                            node[0x5e2] = 5;
                            put(node, 0x588, if j == depth { key } else { 9876 });
                            put(node, 0x5e8, ptr + j as u64 + 1);
                        }
                        [1 << 63, ptr, depth as u64, [5, 35, 215][depth]]
                    }
                };
                for (i, x) in header.into_iter().enumerate() {
                    put(&mut record, 168 + side * 32 + i * 8, x);
                }
            }
            put(&mut record, 264, 91);
            let book = Book::from_record(&record, |p| Some(&nodes[p as usize - 1])).unwrap();
            assert_eq!(book.keys, expected);
            assert_eq!(book.stored, 91);
            println!(
                "L {left} {right} {} {}",
                book.keys[0].unsigned_abs(),
                book.keys[1].unsigned_abs()
            );
        }
    }
}

#[test]
fn bad_backing() {
    let mut record = [0; 288];
    for (header, error) in [
        ([1, 3, 2, 1], LevelError::InvalidRing),
        ([1, 3, 0, 2], LevelError::InvalidRing),
        ([2, 3, 1, 1], LevelError::MissingBytes(3)),
        ([1 << 63, 3, 0, 1], LevelError::InvalidTree),
        ([1 << 63, 3, 1, 9], LevelError::InvalidTree),
    ] {
        for (i, x) in header.into_iter().enumerate() {
            put(&mut record, 168 + i * 8, x);
        }
        let data = vec![0; if header[0] == 2 { 143 } else { 1520 }];
        assert_eq!(
            Book::from_record(&record, |_| Some(&data)).err(),
            Some(error)
        );
    }
}
