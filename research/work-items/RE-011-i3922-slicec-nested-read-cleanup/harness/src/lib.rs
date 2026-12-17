//! Node #115 nested archive-read cleanup boundaries; independently authored MIT.
//!
//! These are bounded frame projections, not complete async frame definitions.
//! The external Rust-ABI destructor is deliberately undefined in production:
//! it denotes the existing archive point-future cleanup boundary. No substitute
//! callee implementation is included in the compared compiler object.

#[cfg(not(test))]
extern "Rust" {
    fn drop_archive_point(frame: *mut u8);
}

/// # Safety
/// `frame` must name a live, exclusively owned frame of at least 0x161 bytes.
/// If all three states are suspended, its child at +0x60 must satisfy the
/// archive point-future destructor's ownership and layout preconditions.
#[no_mangle]
pub unsafe fn cleanup_block_by_hash(frame: *mut u8) {
    if *frame.add(0x160) == 3 && *frame.add(0x14a) == 3 && *frame.add(0x131) == 3 {
        drop_archive_point(frame.add(0x60));
    }
}

/// # Safety
/// As above, with at least 0x171 bytes and the child at +0x50.
#[no_mangle]
pub unsafe fn cleanup_transaction_by_hash(frame: *mut u8) {
    if *frame.add(0x170) == 3 && *frame.add(0x139) == 3 && *frame.add(0x121) == 3 {
        drop_archive_point(frame.add(0x50));
    }
}

/// # Safety
/// As above, with at least 0x161 bytes and the child at +0x60.
#[no_mangle]
pub unsafe fn cleanup_count_by_hash(frame: *mut u8) {
    if *frame.add(0x160) == 3 && *frame.add(0x149) == 3 && *frame.add(0x131) == 3 {
        drop_archive_point(frame.add(0x60));
    }
}

/// Shared by the system-transactions and transaction-by-block-hash/index paths.
/// # Safety
/// As above, with at least 0x179 bytes and the child at +0x50.
#[no_mangle]
pub unsafe fn cleanup_indexed_by_hash(frame: *mut u8) {
    if *frame.add(0x178) == 3 && *frame.add(0x139) == 3 && *frame.add(0x121) == 3 {
        drop_archive_point(frame.add(0x50));
    }
}

// A test-only call observer checks dispatch; it is never in the compared object
// and provides no evidence about the archive destructor's implementation.
#[cfg(test)]
std::thread_local! {
    static CALLS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}
#[cfg(test)]
unsafe fn drop_archive_point(frame: *mut u8) {
    CALLS.with(|calls| calls.borrow_mut().push(frame as usize));
}

#[cfg(test)]
mod tests {
    use super::*;
    type Cleanup = unsafe fn(*mut u8);
    #[test]
    fn all_single_tag_values_and_small_state_cartesian_product() {
        let rows: [(Cleanup, [usize; 3], usize); 4] = [
            (cleanup_block_by_hash, [0x160, 0x14a, 0x131], 0x60),
            (cleanup_transaction_by_hash, [0x170, 0x139, 0x121], 0x50),
            (cleanup_count_by_hash, [0x160, 0x149, 0x131], 0x60),
            (cleanup_indexed_by_hash, [0x178, 0x139, 0x121], 0x50),
        ];
        let mut cases = 0;
        for (cleanup, offsets, child) in rows {
            let mut tags = Vec::new();
            for i in 0..3 {
                for tag in 0..=255 {
                    let mut row = [3; 3];
                    row[i] = tag;
                    tags.push(row);
                }
            }
            for a in 0..=4 { for b in 0..=4 { for c in 0..=4 {
                tags.push([a, b, c]);
            }}}
            for state in tags {
                let mut frame = vec![0xa5; offsets[0] + 1];
                for (offset, tag) in offsets.into_iter().zip(state) { frame[offset] = tag; }
                let before = frame.clone();
                let base = frame.as_mut_ptr();
                CALLS.with(|calls| calls.borrow_mut().clear());
                unsafe { cleanup(base); }
                let expected = if state == [3; 3] { vec![base as usize + child] } else { vec![] };
                CALLS.with(|calls| assert_eq!(*calls.borrow(), expected));
                assert_eq!(frame, before, "wrapper must not write frame state");
                cases += 1;
            }
        }
        assert_eq!(cases, 3572);
    }
}
