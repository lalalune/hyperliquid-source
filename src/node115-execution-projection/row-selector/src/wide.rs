use core::cmp::Ordering;

fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

fn keys<'a>(
    descriptor: &[u8; 24],
    resolve: &mut impl FnMut(&[u8; 24]) -> &'a [[u8; 20]],
) -> &'a [[u8; 20]] {
    if word(descriptor) == 0 {
        return &[];
    }
    let count = word(&descriptor[16..]) as usize;
    if count == 0 {
        return &[];
    }
    &resolve(descriptor)[..count]
}

/// Select the native 64-byte result row whose first word feeds owner +0x2d8.
/// Equal rows select the later index. Only word ties need the map comparator
/// (0x2e35350, current then candidate), and only map ties visit trailing keys.
///
/// Inputs are valid x86-64 row images. Supply map ordering for the 32-byte
/// descriptors and keys in native visit order for each 24-byte descriptor.
/// No native pointers are dereferenced. A null root suppresses the count.
///
/// # Panics
/// Panics if a resolved key slice is shorter than its declared count.
pub fn select_64<'a>(
    rows: &[[u8; 64]],
    mut compare_map: impl FnMut(&[u8; 32], &[u8; 32]) -> Ordering,
    mut resolve_keys: impl FnMut(&[u8; 24]) -> &'a [[u8; 20]],
) -> Option<usize> {
    let mut current = rows.first()?;
    let mut selected = 0;
    for (index, candidate) in rows.iter().enumerate().skip(1) {
        let order = word(current)
            .cmp(&word(candidate))
            .then_with(|| {
                compare_map(
                    current[8..40].try_into().unwrap(),
                    candidate[8..40].try_into().unwrap(),
                )
            })
            .then_with(|| {
                let left = keys(current[40..].try_into().unwrap(), &mut resolve_keys);
                let right = keys(candidate[40..].try_into().unwrap(), &mut resolve_keys);
                left.cmp(right)
            });
        if order != Ordering::Greater {
            selected = index;
            current = candidate;
        }
    }
    Some(selected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(first: u64, map: u8, root: u64, count: u64) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..8].copy_from_slice(&first.to_le_bytes());
        bytes[39] = map;
        bytes[40..48].copy_from_slice(&root.to_le_bytes());
        bytes[56..].copy_from_slice(&count.to_le_bytes());
        bytes
    }

    #[test]
    fn unsigned_and_map_short_circuits() {
        let rows = [
            row(1 << 63, 0, 1, 1),
            row(i64::MAX as u64, 9, 1, 1),
            row(u64::MAX, 1, 1, 1),
            row(u64::MAX, 3, 1, 1),
            row(u64::MAX, 2, 1, 1),
        ];
        let mut calls = 0;
        for (n, expected) in [None, Some(0), Some(0), Some(2), Some(3), Some(3)]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                select_64(
                    &rows[..n],
                    |a, b| {
                        calls += 1;
                        a[31].cmp(&b[31])
                    },
                    |_| unreachable!()
                ),
                expected
            );
        }
        assert_eq!(calls, 3);
    }

    #[test]
    fn null_root_zero_count_prefix_and_last_equal() {
        let mut last = [0; 20];
        last[19] = 0xff;
        let keys = [[0; 20], last];
        let rows = [
            row(7, 0, 0, u64::MAX),
            row(7, 0, 1, 0),
            row(7, 0, 2, 1),
            row(7, 0, 2, 2),
            row(7, 0, 2, 1),
            row(7, 0, 3, 1),
            row(7, 0, 2, 2),
            row(7, 0, 3, 1),
        ];
        for (i, expected) in [0, 1, 2, 3, 3, 5, 5, 7].into_iter().enumerate() {
            assert_eq!(
                select_64(
                    &rows[..=i],
                    |_, _| Ordering::Equal,
                    |d| match word(d) {
                        2 => &keys,
                        3 => &keys[1..],
                        _ => unreachable!(),
                    }
                ),
                Some(expected)
            );
        }
    }
}
