//! Read-only lookup for the sentinel tree branch of the #115 account map.
//! The resolver maps opaque node identifiers to offline little-endian bytes.
//! Nodes must have sorted keys. No native pointer is dereferenced.

use super::TokenBalance;

/// Invalid offline input, separate from the node's settlement codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    MissingNode(u64),
    Truncated,
    InvalidCount(u16),
}

fn read<const N: usize>(node: &[u8], offset: usize) -> Result<[u8; N], ReadError> {
    node.get(offset..offset + N)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ReadError::Truncated)
}

/// Search from the root and height at account offsets +8 and +16 when
/// the first qword equals 1 << 63. Height zero denotes a leaf.
pub fn lookup<'a>(
    mut root: u64,
    mut height: u64,
    token: u64,
    mut resolve: impl FnMut(u64) -> Option<&'a [u8]>,
) -> Result<Option<TokenBalance>, ReadError> {
    if root == 0 {
        return Ok(None);
    }
    loop {
        let node = resolve(root).ok_or(ReadError::MissingNode(root))?;
        let count = u16::from_le_bytes(read(node, 0x16a)?);
        // The key array starts at +8 and must end before values at +0x60.
        if count > 11 {
            return Err(ReadError::InvalidCount(count));
        }
        let word = |offset| read(node, offset).map(u64::from_le_bytes);
        let mut index = 0;
        while index < usize::from(count) {
            match token.cmp(&word(8 + index * 8)?) {
                core::cmp::Ordering::Less => break,
                core::cmp::Ordering::Equal => {
                    let offset = 0x60 + index * 24;
                    return Ok(Some(TokenBalance {
                        total: word(offset)?,
                        held: word(offset + 8)?,
                    }));
                }
                core::cmp::Ordering::Greater => index += 1,
            }
        }
        if height == 0 {
            return Ok(None);
        }
        root = word(0x170 + index * 8)?;
        height -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoarseWeight, Projection, project_with_lookup, reserved_token_address};

    #[test]
    fn projection_resolves_only_reachable_keys() {
        let mut leaf = [0u8; 0x16c];
        leaf[0x16a] = 1;
        leaf[8] = 7;
        let weight = CoarseWeight::new(500).unwrap();
        let ids = [7, 9, 11];
        let skipped = project_with_lookup(
            reserved_token_address(9),
            ids,
            weight,
            |_| -> Result<_, ReadError> { panic!("reserved account read") },
        );
        assert!(matches!(
            skipped,
            Ok(Projection::Skip {
                lookup_count: 0,
                ..
            })
        ));
        for (total, held, expected) in [(3u64, 1u64, 19), (u64::MAX, 0, 14)] {
            leaf[0x60..0x68].copy_from_slice(&total.to_le_bytes());
            leaf[0x68..0x70].copy_from_slice(&held.to_le_bytes());
            let result = project_with_lookup([0; 20], ids, weight, |key| {
                assert_eq!(key, 7);
                lookup(1, 0, key, |_| Some(&leaf))
            });
            assert!(
                matches!(result, Ok(Projection::Error { code, lookup_count: 1, .. }) if code == expected)
            );
        }
    }

    #[test]
    fn second_lookup_restarts_at_root() {
        let mut root = [0u8; 0x180];
        root[0x16a] = 1;
        root[8] = 5;
        root[0x170] = 2;
        root[0x178] = 3;
        let mut left = [0u8; 0x16c];
        left[0x16a] = 1;
        left[8] = 4;
        left[0x60] = 3;
        let mut right = left;
        right[8] = 6;
        right[0x60] = 7;
        let mut trace = [0; 4];
        let mut calls = trace.iter_mut();
        let result =
            project_with_lookup([0; 20], [6, 4, 8], CoarseWeight::new(250).unwrap(), |key| {
                lookup(1, 1, key, |id| {
                    *calls.next().unwrap() = id;
                    match id {
                        1 => Some(&root),
                        2 => Some(&left),
                        3 => Some(&right),
                        _ => None,
                    }
                })
            });
        assert_eq!(trace, [1, 3, 1, 2]);
        assert!(
            matches!(result, Ok(Projection::Success { balances: [7,3], rows, row_count: 3, .. }) if rows[2].amount == 4000)
        );
    }

    #[test]
    fn missing_and_invalid_images_are_distinct() {
        assert_eq!(lookup(0, 0, 1, |_| panic!()), Ok(None));
        let mut node = [0u8; 0x16c];
        assert_eq!(lookup(1, 0, 1, |_| Some(&node)), Ok(None));
        assert_eq!(lookup(1, 1, 1, |_| Some(&node)), Err(ReadError::Truncated));
        node[0x16a] = 12;
        assert_eq!(
            lookup(1, 0, 1, |_| Some(&node)),
            Err(ReadError::InvalidCount(12))
        );
        assert_eq!(lookup(1, 0, 1, |_| None), Err(ReadError::MissingNode(1)));
    }
}
