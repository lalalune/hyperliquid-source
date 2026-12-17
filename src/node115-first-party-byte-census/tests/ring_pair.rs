//! RE-001 #3906. Compare the census leaf with the two nested ring lookup sites.
//! Only the addresses of the two half-rows are modeled, not their contents.
#[cfg(test)]
use node115_first_party_byte_census::fp_bounded_offset;
use std::collections::VecDeque;

type Row = [[u8; 32]; 2];

#[inline(never)]
pub fn row_offset(rows: &VecDeque<Row>) -> Result<usize, usize> {
    rows.binary_search_by(|_| std::cmp::Ordering::Equal)
}

pub fn selected_halves(rows: &VecDeque<Row>) -> Option<(&[u8; 32], &[u8; 32])> {
    let [left, right] = rows.get(row_offset(rows).ok()?)?;
    Some((left, right))
}

#[cfg(test)]
fn physical_ring<T>(cap: usize, head: usize, len: usize, item: impl Fn(usize) -> T) -> VecDeque<T> {
    let mut ring = VecDeque::with_capacity(cap);
    assert_eq!(ring.capacity(), cap);
    ring.extend((0..cap).map(&item));
    for slot in 0..head {
        ring.pop_front();
        ring.push_back(item(slot));
    }
    ring.truncate(len);
    let (a, b) = ring.as_slices();
    assert_eq!(
        (a.len(), b.len()),
        (len.min(cap - head), len.saturating_sub(cap - head))
    );
    ring
}

#[test]
fn nested_ring_addresses() {
    let mut cases = 0;
    let mut differs_from_back = 0;
    for cap in 0usize..=32 {
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let words = physical_ring(cap, head, len, |i| i as u64);
                let rows = physical_ring(cap, head, len, |i| [[i as u8; 32], [!i as u8; 32]]);
                // 0x42304d7 takes the early index only for strict unsigned below.
                // Otherwise the halving loop sums the successive decrements.
                let expected = if len == 0 {
                    Err(0)
                } else if cap - head < len {
                    Ok(cap - head)
                } else {
                    let mut remaining = len;
                    let mut index = 0;
                    while remaining > 1 {
                        index += remaining >> 1;
                        remaining -= remaining >> 1;
                    }
                    Ok(index)
                };
                assert_eq!(fp_bounded_offset(&words), expected);
                assert_eq!(row_offset(&rows), expected);
                // Distinct physical slot labels expose wrong wrap and half selection.
                let pair = selected_halves(&rows);
                if len == 0 {
                    assert!(pair.is_none());
                } else {
                    let slot = if head + len > cap { 0 } else { head + len - 1 } as u8;
                    let (left, right) = pair.unwrap();
                    assert_eq!((*left, *right), ([slot; 32], [!slot; 32]));
                    assert_eq!(right.as_ptr() as usize - left.as_ptr() as usize, 32);
                    differs_from_back += usize::from(rows.back().unwrap()[0] != *left);
                }
                cases += 1;
            }
        }
    }
    // At least two rows after wrap: sum of (cap-1) choose 2 for cap=1..32.
    assert_eq!(differs_from_back, 32 * 31 * 30 / 6);
    println!("ring cases={cases} disagree_with_back={differs_from_back}");
}
