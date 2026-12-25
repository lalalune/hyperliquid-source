use std::cmp::Ordering;

type Pair = (u64, CheckedArchiveRow);
type Height = Result<Option<u64>, StoredDecodeError>;

// Adapt the optional part loop from RE-009-i3910-storage-dec24-range-scan,
// harness/table.rs, Part for u64. A bare prefix has no key. A non-empty
// suffix must supply exactly one complete part.
// The identity of the malformed key error is unknown. Both unit tags of
// the observed error are free of owned payloads.
fn read_height(suffix: &[u8]) -> Height {
    let mut encoded = [0u8; 8];
    let parts = match suffix.len() {
        0 => 0usize,
        8 => {
            encoded.copy_from_slice(suffix);
            1
        }
        _ => return Err(StoredDecodeError::A),
    };
    Ok((0..parts).map(|_| u64::from_be_bytes(encoded)).last())
}

fn height(suffix: &[u8]) -> Option<u64> {
    read_height(suffix).ok().flatten()
}

fn fixed_height(suffix: &[u8]) -> Height {
    if suffix.is_empty() {
        return Ok(None);
    }
    let bytes = suffix.try_into().map_err(|_| StoredDecodeError::A)?;
    Ok(Some(u64::from_be_bytes(bytes)))
}

fn consuming_height(mut suffix: &[u8]) -> Height {
    use alloy_primitives::bytes::Buf;
    if suffix.is_empty() {
        return Ok(None);
    }
    let height = suffix.try_get_u64().map_err(|_| StoredDecodeError::A)?;
    if !suffix.is_empty() {
        return Err(StoredDecodeError::A);
    }
    Ok(Some(height))
}

// Hold the cursor and value logic constant while changing the parser or
// how it discards errors. All eight specializations run on the same data.
macro_rules! scanner {
    ($name:ident, $pairs:ident, $key:ident, $pat:pat, $parse:expr, $height:ident) => {
        #[inline(never)]
        pub fn $name(&self, query: Scan) -> Vec<CheckedArchiveRow> {
            self.$pairs(query).into_iter().map(|(_, v)| v).collect()
        }

        #[inline(always)]
        fn $pairs(&self, query: Scan) -> Vec<Pair> {
            let Scan {
                start,
                end,
                reverse,
                limit,
            } = query;
            if start > end || limit == Some(0) {
                return Vec::new();
            }
            let mut rows = Vec::new();
            let low = self.prefix.key(start);
            let high = self.prefix.key(end);
            let prefix = self.prefix.key_prefix();
            let mut cursor = self.db.raw_iterator();
            let (far, stop) = if reverse {
                cursor.seek_for_prev(high);
                (low, Ordering::Less)
            } else {
                cursor.seek(low);
                (high, Ordering::Greater)
            };
            while cursor.valid() {
                let Some(key) = cursor.key() else { break };
                let Some($key) = key.strip_prefix(prefix.as_slice()) else {
                    break;
                };
                if key.cmp(far.as_slice()) == stop {
                    break;
                }
                let Some(value) = cursor.value() else { break };
                if let $pat = $parse {
                    if let Some(row) = decode_stored(value).map_err(drop).ok() {
                        push_row::append(&mut rows, ($height, row));
                        if limit.is_some_and(|l| rows.len() >= l) {
                            break;
                        }
                    }
                }
                if reverse {
                    cursor.prev();
                } else {
                    cursor.next();
                }
            }
            rows
        }
    };
}

impl BlockReader {
    scanner!(
        scan,
        pairs,
        k,
        Some(h),
        read_height(k).map_err(drop).ok().flatten(),
        h
    );
    scanner!(
        scan_default,
        pairs_default,
        k,
        Some(h),
        fixed_height(k).unwrap_or_default(),
        h
    );
    scanner!(scan_fixed, pairs_fixed, k, Ok(Some(h)), fixed_height(k), h);
    scanner!(
        scan_flat,
        pairs_flat,
        k,
        Some(h),
        fixed_height(k).ok().flatten(),
        h
    );
    scanner!(scan_read, pairs_read, k, Some(h), height(k), h);
    scanner!(
        scan_transposed,
        pairs_transposed,
        k,
        Some(Ok(h)),
        read_height(k).transpose(),
        h
    );
    scanner!(
        scan_keep,
        pairs_keep,
        k,
        Some(h),
        read_height(k)
            .map_err(std::convert::identity)
            .ok()
            .flatten(),
        h
    );
    scanner!(
        scan_chunks,
        pairs_chunks,
        k,
        Some(h),
        consuming_height(k).map_err(drop).ok().flatten(),
        h
    );
}

mod push_row {
    use super::Pair;

    pub(super) fn append(rows: &mut Vec<Pair>, item: Pair) {
        rows.push(item);
    }
}
