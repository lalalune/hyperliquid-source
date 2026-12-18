// Independently authored, MIT. Native layout candidate, not original source.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Tx { pub prefix: u128, pub unused: [u8;48], pub zero: u128,
    pub other: u128, pub priority: u128, pub tail: [u8;224] }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Receipt { pub unused: [u64;3], pub cumulative: u64, pub tail: u64 }
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Row { pub reward: u128, pub gas: u64 }
#[repr(C)]
pub struct Input { pub tx: *const Tx, pub tx_len: usize, pub receipts: *const Receipt,
    pub receipt_len: usize, pub index: usize, pub end: usize, pub base: *const u64,
    pub previous: u64 }
/// Caller guarantees readable arrays through end and a readable base fee.
/// The two length fields are iterator context; end is already the zipped bound.
#[no_mangle]
#[inline(never)]
pub unsafe fn collect_rewards(mut input: Input) -> Vec<Row> {
    std::iter::from_fn(move || {
        if input.index >= input.end { return None; }
        let current = (*input.receipts.add(input.index)).cumulative;
        let gas = current - input.previous;
        input.previous = current;
        let tx = &*input.tx.add(input.index);
        input.index += 1;
        let cap = if tx.prefix == 0 { tx.zero } else { tx.other };
        let difference = cap.saturating_sub(*input.base as u128);
        let reward = if tx.prefix < 2 { difference } else { difference.min(tx.priority) };
        Some(Row { reward, gas })
    }).collect()
}
