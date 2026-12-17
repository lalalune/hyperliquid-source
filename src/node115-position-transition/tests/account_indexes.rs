use node115_position_transition::{AccountIndexes, select_side};

fn side() -> node115_position_transition::SelectedSide {
    let mut context = [0u8; 0x240];
    context[0x120] = 1;
    context[0x218..0x22c].fill(0x80);
    select_side(&context, 1).unwrap()
}

#[test]
fn membership_matrix() {
    let side = side();
    let key = [0x80; 20];
    let mut neighbor = key;
    neighbor[19] -= 1;
    for before in [0, 1, u64::MAX] {
        for after in [0, 1, u64::MAX] {
            for present in [false, true] {
                let mut indexes = AccountIndexes::default();
                indexes.nonempty.insert(neighbor);
                if present {
                    indexes.nonempty.insert(key);
                    indexes.touched.insert(key);
                }
                let result =
                    side.with_account_indexes(&mut indexes, before, || Ok::<_, ()>((after, 42)));
                assert_eq!(result, Ok(42));
                assert_eq!(indexes.touched, [key].into());
                assert!(indexes.nonempty.contains(&neighbor));
                let found = indexes.nonempty.contains(&key);
                assert_eq!(indexes.nonempty.len(), 1 + usize::from(found));
                assert_eq!(
                    found,
                    match (before, after) {
                        (0, 1..) => true,
                        (1.., 0) => false,
                        _ => present,
                    }
                );
                println!(
                    "matrix {before} {after} {} {}",
                    u8::from(present),
                    u8::from(found)
                );
            }
        }
    }
}

#[test]
fn stopped_update_keeps_first_insert_only() {
    let side = side();
    let mut indexes = AccountIndexes::default();
    indexes.nonempty.insert(side.account);
    let result = side.with_account_indexes(&mut indexes, 1, || Err::<(u64, ()), _>("stop"));
    assert_eq!(result, Err("stop"));
    assert_eq!(indexes.touched, [side.account].into());
    assert_eq!(indexes.nonempty, [side.account].into());
}
