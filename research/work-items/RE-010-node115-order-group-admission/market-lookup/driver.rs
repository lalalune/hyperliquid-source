use node115_order_group_admission::conversion::{after_lookup, Converted, Market};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};

fn main() {
    let mut cases = Vec::new();
    io::stdin().read_to_end(&mut cases).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for case in cases.chunks_exact(32) {
        let word = |i| u64::from_le_bytes(case[i..i + 8].try_into().unwrap());
        let mut row = [0; 56];
        row[9] = 2;
        row[16] = 100;
        row[24..32].copy_from_slice(&(100_000_000 * u64::from(case[16])).to_le_bytes());
        row[54] = case[17];
        row[36] = case[23];
        let asset = word(0);
        let scaled = Converted::scale(&row, asset, 0).unwrap();
        let mut halted = BTreeSet::from([asset.wrapping_sub(1), asset.wrapping_add(1)]);
        if case[18] == 1 {
            halted.insert(asset);
        }
        let user = [0x34; 20];
        let mut users = BTreeSet::from([[0x33; 20], [0x35; 20]]);
        if case[22] == 1 {
            users.insert(user);
        }
        let market = Market {
            halted: &halted,
            users: &users,
            account_word: word(8),
            limit: word(24),
            mode: case[19],
            default_enabled: case[20],
        };
        let mut called = false;
        let slot = scaled.lookup(
            &row,
            &user,
            &market,
            |who, id| {
                assert_eq!((*who, id), (user, asset));
                called = true;
                [None, Some(0), Some(1 << 31)][case[21] as usize]
            },
            &std::array::from_fn(|i| 201 + i as u8),
            std::array::from_fn(|i| i as u8),
        );
        let result = after_lookup(&row, slot, [171; 112]);
        out.write_all(&[called as u8, result.is_ok() as u8])
            .unwrap();
        out.write_all(&slot).unwrap();
        out.write_all(&result.unwrap_or_else(|e| e)).unwrap();
    }
}
