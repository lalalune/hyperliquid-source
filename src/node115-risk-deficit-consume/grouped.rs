//! Local fold of #115 0x3914420. The surrounding parallel split and merge are unknown.
use crate::am::{Deficit, Oracle, UserState};
use crate::margin_resolver::Store;
use crate::scan::Params;

#[repr(C)]
pub struct Entry {
    pub state: UserState,
    // Only the state prefix and trailing key are identified in this caller.
    pub unknown: [u8; 48],
    pub user: [u8; 20],
}

#[repr(C)]
pub struct Group {
    pub user: [u8; 20],
    pub deficits: Vec<Deficit>,
}

/// Append to the incoming folder, retaining one vector per qualifying entry.
pub fn append(
    groups: &mut Vec<Group>,
    entries: &[Entry],
    params: &Params,
    oracle: &Oracle,
    store: &Store,
) {
    for entry in entries {
        let user = entry.user;
        let deficits = entry
            .state
            .margin_deficits(&user, params.req, params.cap, oracle, store);
        if !deficits.is_empty() {
            groups.push(Group { user, deficits });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::am::{L1Map, Row};
    use crate::margin_resolver::CustomTables;
    use crate::margin_user_state::MarginRequirement;
    use crate::position_summary::Position;
    use std::mem::{offset_of, size_of};

    #[test]
    fn grouped_fold() {
        assert_eq!(size_of::<Entry>(), 0x98);
        assert_eq!(offset_of!(Entry, user), 0x80);
        assert_eq!(size_of::<Group>(), 48);
        assert_eq!(offset_of!(Group, deficits), 24);
        assert_eq!(size_of::<Deficit>(), 48);
        let params = Params {
            req: MarginRequirement::Initial,
            cap: 10.try_into().unwrap(),
        };
        let store = Store {
            prefix: [0; 6],
            custom: CustomTables::Tree(Default::default()),
            unknown: 0,
            default_metadata: 0,
        };
        let oracle = Oracle {
            rows: vec![Row {
                w: [0; 4],
                px: 20,
                z: [0; 7],
            }],
        };
        let entry = |balance, last, isolated| {
            let mut positions = std::collections::VecDeque::new();
            if isolated {
                positions.push_back((
                    0,
                    Position {
                        mode: 1,
                        leverage: 4.try_into().unwrap(),
                        balance: -121,
                        size: 8,
                        unknown: [0; 4],
                        table_id: 0,
                    },
                ));
            }
            let mut user = [0xab; 20];
            user[19] = last;
            Entry {
                state: UserState {
                    positions: L1Map::Small(positions),
                    other: [0; 5],
                    balance,
                },
                unknown: [0xff; 48],
                user,
            }
        };
        let entries = [
            entry(-1, 1, false),
            entry(0, 2, false),
            entry(-3, 3, true),
            entry(1, 4, false),
            entry(0, 1, true),
        ];
        let mut out = Vec::with_capacity(1);
        append(&mut out, &entries[..1], &params, &oracle, &store);
        append(&mut out, &[], &params, &oracle, &store);
        assert_eq!(out.len(), 1);
        append(&mut out, &entries[1..], &params, &oracle, &store);
        assert_eq!(out.len(), 3);
        for group in &out {
            println!("retained {} {}", group.user[19], group.deficits.len());
        }
        for (group, i) in out.iter().zip([0, 2, 4]) {
            assert_eq!(group.user, entries[i].user);
            assert!(group.deficits.iter().all(|d| d.user == group.user));
        }
        let rows = out
            .iter()
            .map(|g| {
                g.deficits
                    .iter()
                    .map(|d| (d.asset, d.value))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rows,
            [
                vec![(None, -1)],
                vec![(None, -3), (Some(0), -1)],
                vec![(Some(0), -1)]
            ]
        );
    }
}
