//! Data-block layout for bytewise point lookup. The optional hash table
//! supplies restart hints. Full ordered search needs only its boundaries.
use crate::data_block_hash_index::HashIndex;

/// Split decoded entries from their fixed32 restart offsets. Entry decoding
/// must still check that each restart coincides with a non-shared key.
pub(super) fn data_layout(block: &[u8]) -> Option<(&[u8], &[u8])> {
    let (content, footer) = block.split_last_chunk::<4>()?;
    let packed = u32::from_le_bytes(*footer);
    // Above 64 KiB RocksDB treats all 32 bits as the legacy restart count.
    let hashed = block.len() <= 1 << 16 && packed >> 31 != 0;
    let count = if hashed { packed & 0x7fff_ffff } else { packed } as usize;
    if count == 0 {
        return None;
    }
    let prefix = if hashed {
        // At most 254 restart indices fit before the two byte sentinels.
        if count > 254 {
            return None;
        }
        let (prefix, _) = HashIndex::split_from(content)?;
        let buckets = &content[prefix.len()..content.len() - 2];
        if buckets.iter().any(|&i| i < 254 && usize::from(i) >= count) {
            return None;
        }
        prefix
    } else {
        content
    };
    let (entries, offsets) = prefix.split_at(prefix.len().checked_sub(count.checked_mul(4)?)?);
    let mut prev = None;
    for raw in offsets.chunks_exact(4) {
        let at = u32::from_le_bytes(raw.try_into().ok()?) as usize;
        if prev.map_or(at != 0, |last| at <= last || at >= entries.len()) {
            return None;
        }
        prev = Some(at);
    }
    Some((entries, offsets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_footer_and_hash_map_have_separate_counts() {
        let plain = [9, 7, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0];
        let mut hashed = plain[..10].to_vec();
        hashed.extend([0, 1, 254, 255, 1, 5, 0, 2, 0, 0, 128]);
        assert_eq!(data_layout(&hashed), data_layout(&plain));
        assert_eq!(data_layout(&plain), Some((&plain[..2], &plain[2..10])));
        for (index, replacement) in [(2, 1), (6, 0), (6, 2), (10, 2), (15, 0), (16, 1), (17, 0)] {
            let mut bad = hashed.clone();
            bad[index] = replacement;
            assert_eq!(data_layout(&bad), None);
        }
        for n in 0..10 {
            assert_eq!(data_layout(&hashed[..n]), None);
        }
    }

    #[test]
    fn maximum_hash_region_includes_the_fixed_footer() {
        let mut block = vec![0; (1 << 16) - 11];
        block.extend([0, 0, 0, 0, 255, 1, 0, 1, 0, 0, 128]);
        assert_eq!(data_layout(&block).unwrap().0.len(), (1 << 16) - 11);
        block.insert(0, 0);
        assert_eq!(data_layout(&block), None);
        *block.last_mut().unwrap() = 0;
        assert!(data_layout(&block).is_none());
        let n = block.len();
        block[n - 8..n - 4].fill(0);
        assert_eq!(data_layout(&block).unwrap().0.len(), n - 8);
    }
}
