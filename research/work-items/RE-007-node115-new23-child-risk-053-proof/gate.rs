// MIT. Semantic slice of the single-user path. No target ABI exported.
use state::{am::Deficit, User};

/// True reaches the hit continuation. Only a miss constructs a result here.
/// Keep the raw payload because the caller forwards it even for a cross query.
#[no_mangle]
#[inline(never)]
pub fn deficit_gate(
    rows: &[Deficit],
    user: &User,
    tag: u64,
    payload: u64,
    out: &mut [u8; 40],
) -> bool {
    let wanted = (tag != 0).then_some(payload);
    if rows.iter().any(|row| row.asset == wanted) {
        return true;
    }
    out[..2].copy_from_slice(&33u16.to_le_bytes());
    out[2..22].copy_from_slice(user);
    out[24..32].copy_from_slice(&tag.to_le_bytes());
    out[32..].copy_from_slice(&payload.to_le_bytes());
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use state::am::{L1Map, Oracle, Row, UserState};
    use state::margin_resolver::{CustomTables, Store};
    use state::margin_user_state::MarginRequirement;
    use state::position_summary::Position;
    use std::mem::{offset_of, size_of};

    #[test]
    fn from_child() {
        assert_eq!(size_of::<Deficit>(), 48);
        assert_eq!(offset_of!(Deficit, asset), 0);
        assert_eq!(MarginRequirement::Backstop as u8, 3);
        let user = std::array::from_fn(|i| i as u8);
        let store = Store {
            prefix: [0; 6],
            custom: CustomTables::Tree(Default::default()),
            unknown: 0,
            default_metadata: 0,
        };
        let oracle = Oracle {
            rows: vec![Row {
                w: [0; 4],
                px: 10,
                z: [0; 7],
            }],
        };
        // Four producer outputs: empty, cross, isolated, both (cross first).
        for mask in 0..4 {
            let position = Position {
                mode: 1,
                leverage: 5.try_into().unwrap(),
                balance: if mask & 2 == 0 { 100 } else { -100 },
                size: 1,
                unknown: [0; 4],
                table_id: 5,
            };
            let s = UserState {
                positions: L1Map::Small([(0, position)].into()),
                other: [0; 5],
                balance: -(mask & 1),
            };
            let rows = s.margin_deficits(
                &user,
                MarginRequirement::Backstop,
                1.try_into().unwrap(),
                &oracle,
                &store,
            );
            assert_eq!(rows.len(), mask.count_ones() as usize);
            for (tag, payload, hit) in [
                (0, u64::MAX, mask & 1 != 0),
                (1, 0, mask & 2 != 0),
                (1, 1 << 32, false),
            ] {
                let mut out = [0xcc; 40];
                assert_eq!(deficit_gate(&rows, &user, tag, payload, &mut out), hit);
                let mut expected = [0xcc; 40];
                if !hit {
                    expected[..2].copy_from_slice(&[0x21, 0]);
                    for i in 0..20 {
                        expected[i + 2] = i as u8;
                    }
                    expected[24] = tag as u8;
                    expected[25..32].fill(0);
                    expected[32..].copy_from_slice(&payload.to_le_bytes());
                }
                assert_eq!(out, expected);
            }
        }
    }
}
