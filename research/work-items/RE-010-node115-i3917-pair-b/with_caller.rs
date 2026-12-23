// Compile-only layout control. The owned iterator needs cleanup if a call unwinds.
#[path = "../RE-011-node115-bridge-identity-batch-1/probe.rs"]
mod probe;

pub struct Entry {
    address: [u8; 20],
    recipient: [u8; 20],
    amount: u64,
    word: u64,
}

#[no_mangle]
pub fn withdraw_many(owner: &mut probe::Owner, entries: Vec<Entry>) {
    for entry in entries {
        probe::withdraw(owner, entry.address, &entry.recipient, entry.amount, entry.word);
    }
}
