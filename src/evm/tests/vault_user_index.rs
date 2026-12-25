use evm::address_reads::vault_user_index::{vault_user_index, VaultUserEntry};
use std::collections::VecDeque;

#[test]
fn logical_positions_across_every_split() {
    let mut checks = 0;
    for len in 0..=22u8 {
        for head in 0..23 {
            let mut rows = VecDeque::<VaultUserEntry>::with_capacity(23);
            rows.resize(23, [0; 72]);
            for _ in 0..head {
                rows.pop_front();
                rows.push_back([0; 72]);
            }
            rows.truncate(len.into());
            for (i, row) in rows.iter_mut().enumerate() {
                row.fill(255 - i as u8);
                row[..19].fill(128);
                row[19] = 2 * i as u8 + 1;
            }
            assert_eq!(
                rows.as_slices().1.len(),
                (head + len as usize).saturating_sub(23)
            );
            for last in 0..=2 * len {
                let mut key = [128; 20];
                key[19] = last;
                let pos = usize::from(last / 2);
                let expected = if last % 2 == 0 { Err(pos) } else { Ok(pos) };
                assert_eq!(vault_user_index(&rows, &key), expected);
                checks += 1;
            }
            assert_eq!(vault_user_index(&rows, &[127; 20]), Err(0));
            assert_eq!(vault_user_index(&rows, &[255; 20]), Err(len.into()));
            checks += 2;
        }
    }
    assert_eq!(checks, 13225);
}
