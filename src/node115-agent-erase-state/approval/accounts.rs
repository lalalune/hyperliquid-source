//! Account projection for the decoded approval writer.
use super::{Address, Allowance, Approval, Moment, Tracker};
use crate::tracker::write_approved;

/// Initialized mode sets returned by 0x46f3fc0.
#[derive(Clone, Copy)]
pub enum Mode {
    One,
    Two,
    Three,
}

const MEMBERS: [[Address; 4]; 3] = [
    [
        [
            0x7d, 0xb9, 0x97, 0x2a, 0x23, 0x53, 0x70, 0xa3, 0x11, 0xd0, 0xae, 0x3d, 0xfc, 0x54,
            0x5a, 0x95, 0x4c, 0x78, 0x65, 0x99,
        ],
        [
            0xa4, 0x0c, 0xf2, 0x73, 0xde, 0x4f, 0x77, 0x27, 0x8b, 0x91, 0x1d, 0xd4, 0xc6, 0xa0,
            0x23, 0xd6, 0x06, 0x47, 0xd9, 0x79,
        ],
        [
            0xa8, 0x9a, 0x7f, 0x8a, 0xb7, 0xbc, 0xf9, 0xc5, 0x75, 0x42, 0xe2, 0x2d, 0xc0, 0xe4,
            0xb7, 0x68, 0xb0, 0x10, 0x17, 0x62,
        ],
        [
            0xf0, 0x27, 0xb2, 0xab, 0xfa, 0x8d, 0xe8, 0x36, 0xd8, 0xcd, 0xcc, 0xe2, 0x2a, 0xf8,
            0x8b, 0xb8, 0xaa, 0xce, 0xf8, 0x49,
        ],
    ],
    [
        [
            0x17, 0x20, 0x54, 0xcf, 0xc0, 0x1b, 0x32, 0xef, 0xfe, 0x0b, 0xf6, 0xaf, 0x7a, 0x15,
            0xb3, 0x6e, 0x1a, 0xd7, 0x30, 0xb3,
        ],
        [
            0x3c, 0x83, 0xa5, 0xca, 0xe3, 0x2a, 0x05, 0xe8, 0x8c, 0xa6, 0xa0, 0x35, 0x0e, 0xdb,
            0x54, 0x01, 0x94, 0x85, 0x1a, 0x76,
        ],
        [
            0x4d, 0xbf, 0x39, 0x4d, 0xa4, 0xb3, 0x48, 0xb8, 0x8e, 0x80, 0x90, 0xd2, 0x20, 0x51,
            0xaf, 0x83, 0xe4, 0xcb, 0xae, 0xf4,
        ],
        [
            0x94, 0x6b, 0xf3, 0x13, 0x5c, 0x7d, 0x15, 0xe4, 0x46, 0x2b, 0x51, 0x0f, 0x74, 0xb6,
            0xe3, 0x04, 0xaa, 0xbb, 0x5b, 0x21,
        ],
    ],
    [
        [
            0x5a, 0xc9, 0x9d, 0xf6, 0x45, 0xf3, 0x41, 0x48, 0x76, 0xc8, 0x16, 0xca, 0xa1, 0x8b,
            0x2d, 0x23, 0x40, 0x24, 0xb4, 0x87,
        ],
        [
            0x80, 0xf0, 0xcd, 0x23, 0xda, 0x5b, 0xf3, 0xa0, 0x10, 0x11, 0x10, 0xcf, 0xd0, 0xf8,
            0x9c, 0x8a, 0x69, 0xa1, 0x38, 0x4d,
        ],
        [
            0xa8, 0x2f, 0xe7, 0x3b, 0xbd, 0x76, 0x8b, 0xc1, 0x5d, 0x1e, 0xf2, 0xf6, 0x14, 0x2a,
            0x21, 0xff, 0x8b, 0xd7, 0x62, 0xad,
        ],
        [
            0xdf, 0x35, 0xae, 0xe8, 0xef, 0x56, 0x58, 0x68, 0x61, 0x42, 0xac, 0xd1, 0xe5, 0xab,
            0x5d, 0xbc, 0xdf, 0x8c, 0x51, 0xe8,
        ],
    ],
];

/// Rows from each DEX in order, then spot. One row per key per map.
/// A present row with two zero counters still blocks an agent.
pub struct Accounts<'a> {
    pub mode: Mode,
    pub rows: &'a [(Address, [u64; 2])],
    pub children: &'a [(Address, Address)],
}

fn accumulate(total: &mut u64, amount: u64, overflows: &mut usize) {
    *total = total.checked_add(amount).unwrap_or_else(|| {
        *overflows += 1;
        u64::MAX
    });
}

impl Accounts<'_> {
    /// Count calls to the overflow hook, including the second lane.
    /// Only the first lane crosses the owner and child fold boundary.
    pub fn allowance(&self, owner: Address) -> (Allowance, usize) {
        if MEMBERS[self.mode as usize].contains(&owner) {
            return (Allowance::ChainMember, 0);
        }
        let mut sum = 0;
        let mut overflows = 0;
        let children = self
            .children
            .iter()
            .filter_map(|&(parent, k)| (parent == owner).then_some(k));
        for user in core::iter::once(owner).chain(children) {
            let mut lanes = [0, 0];
            for &(key, amounts) in self.rows {
                if key == user {
                    for (lane, value) in lanes.iter_mut().zip(amounts) {
                        accumulate(lane, value, &mut overflows);
                    }
                }
            }
            accumulate(&mut sum, lanes[0], &mut overflows);
        }
        (Allowance::Volume(sum), overflows)
    }

    /// Resolve collisions and compute volume only on a named nonzero write.
    /// Return the status, optional cap and overflow callback count.
    pub fn apply(
        &self,
        tracker: &mut Tracker,
        owner: Address,
        key: Address,
        raw_name: Option<&str>,
        now: Moment,
    ) -> (u16, Option<u64>, usize) {
        let action = Approval {
            owner,
            key,
            raw_name,
            now,
            has_account: key != [0; 20] && self.rows.iter().any(|row| row.0 == key),
        };
        let (name, next) = match action.prepare(tracker) {
            Ok(args) => args,
            Err(code) => return (code, None, 0),
        };
        let (allowance, overflows) = if name.is_some() && key != [0; 20] {
            self.allowance(owner)
        } else {
            (Allowance::Volume(0), 0)
        };
        let (code, cap) =
            write_approved(tracker, owner, name.map(Into::into), next, now, allowance);
        (code, cap, overflows)
    }
}
