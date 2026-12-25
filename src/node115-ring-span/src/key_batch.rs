//! Value-level slice of #115 0x2c47660, starting at 0x2c47d5a.

use super::descriptor;

/// Collect key addresses up to the continuation at 0x2c482c0. On a count
/// rejection return the low word loaded at 0x2c479a3. No later validation,
/// allocation failures or native resource lifetimes are modeled.
///
/// Assumes valid maps, non-null row addresses and normal helper returns.
/// For a tree, supply the key addresses in native iterator order given
/// the nine-word descriptor. No address is dereferenced here.
pub fn key_addresses<I: IntoIterator<Item = u64>>(
    pair: [[u64; 4]; 2],
    additional: &[[u64; 4]],
    mut tree_keys: impl FnMut([u64; 9]) -> I,
) -> Result<Vec<u64>, u16> {
    const LIMIT: u64 = 10_000;
    const REJECT: u16 = 0x158;

    let checked = |map: [u64; 4]| {
        if map[3] > LIMIT {
            Err(REJECT)
        } else {
            Ok(descriptor(map))
        }
    };
    let mut keys = Vec::new();
    let mut append = |span: [u64; 9]| {
        if span[0] == 2 {
            for (mut row, end) in [(span[1], span[2]), (span[3], span[4])] {
                while row != end {
                    keys.push(row);
                    row = row.wrapping_add(48);
                }
            }
        } else {
            keys.extend(tree_keys(span));
        }
    };

    // Both inline descriptors precede the chained collect. Subsequent
    // headers are checked individually immediately before each extension.
    let first = checked(pair[0])?;
    let second = checked(pair[1])?;
    append(first);
    append(second);
    if additional.len() as u64 > LIMIT {
        return Err(REJECT);
    }
    for &map in additional {
        append(checked(map)?);
    }
    Ok(keys)
}
