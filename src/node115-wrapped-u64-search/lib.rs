#![no_std]
#![forbid(unsafe_code)]
//! Logical coordinate relation for two qualified node115 ring-search leaves.
#[derive(Debug, PartialEq, Eq)]
pub struct Search {
    pub status: u64,
    pub index: usize,
}
fn result(status: u64, index: usize) -> Search {
    Search { status, index }
}
fn span(keys: &[u64], start: usize, end: usize, needle: u64) -> Search {
    let mut lo = start;
    let mut hi = end;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if keys[mid] <= needle {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo > start && keys[lo - 1] == needle {
        result(0, lo - 1)
    } else {
        result(1, lo)
    }
}
/// Own refusal for inputs outside the measured finite sorted geometry;
/// this is not a native malformed-pointer or error-handling claim.
pub fn probe(keys: &[u64], capacity: usize, head: usize, needle: u64) -> Option<Search> {
    if capacity > 32 || keys.len() > capacity || keys.windows(2).any(|w| w[0] > w[1]) {
        return None;
    }
    if capacity == 0 {
        return if head == 0 { Some(result(1, 0)) } else { None };
    }
    if head >= 2 * capacity {
        return None;
    }
    if keys.is_empty() {
        return Some(result(1, 0));
    }
    let normalized = if head >= capacity {
        head - capacity
    } else {
        head
    };
    let first = (capacity - normalized).min(keys.len());
    if first < keys.len() {
        let pivot = keys[first];
        if needle == pivot {
            return Some(result(0, first));
        }
        if needle < pivot {
            Some(span(keys, 0, first, needle))
        } else {
            Some(span(keys, first, keys.len(), needle))
        }
    } else {
        Some(span(keys, 0, keys.len(), needle))
    }
}

/// Width of a physical record with a leading little-endian u64 key.
#[derive(Clone, Copy)]
pub enum Record {
    Bytes32,
    Bytes56,
}

/// Search a stable ring sorted in logical order. The reader receives byte
/// offsets from the backing allocation, including repeated probes. It can
/// return None for missing storage. No linear validation pass is performed.
/// Invalid geometry or an unrepresentable backing size also returns None.
pub fn probe_physical(
    record: Record,
    capacity: usize,
    head: usize,
    len: usize,
    needle: u64,
    mut read: impl FnMut(usize) -> Option<u64>,
) -> Option<Search> {
    let stride = match record {
        Record::Bytes32 => 32,
        Record::Bytes56 => 56,
    };
    capacity.checked_mul(stride)?;
    if len > capacity || (head != 0 && head >= capacity * 2) {
        return None;
    }
    if len == 0 {
        return Some(result(1, 0));
    }
    let start = if head >= capacity {
        head - capacity
    } else {
        head
    };
    let first = capacity - start;
    let (mut base, mut size, logical) = if len <= first {
        (start, len, 0)
    } else {
        let pivot = read(0)?;
        if needle == pivot {
            return Some(result(0, first));
        }
        if needle < pivot {
            (start, first, 0)
        } else if len - first == 1 {
            // The second span's only key is still in r10.
            return Some(result(1, len));
        } else {
            (0, len - first, first)
        }
    };
    let origin = base;
    // Both branches retain ceil(size / 2), even for odd spans.
    while size > 1 {
        let half = size / 2;
        if read((base + half) * stride)? <= needle {
            base += half;
        }
        size -= half;
    }
    let key = read(base * stride)?;
    Some(result(
        u64::from(key != needle),
        logical + (base - origin) + usize::from(key < needle),
    ))
}
