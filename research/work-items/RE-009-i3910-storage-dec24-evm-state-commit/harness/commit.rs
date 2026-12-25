//! Node #115 0x38c3240: write the touched accounts of an EVM state into the state LtHash tables.
use state::*;
use std::hint::black_box;
use std::sync::LazyLock;

/// Keccak-256 of the empty string.
const KECCAK_EMPTY: B256 = B256([
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
]);

mod build_mode {
    use std::sync::LazyLock;
    #[inline(never)]
    fn init() -> String {
        std::hint::black_box(String::new())
    }
    pub static BUILD_MODE: LazyLock<String> = LazyLock::new(init);
}

/// The slot table at +0x1210. Its operations are other functions of the node; only the signatures matter here.
mod slots {
    use super::*;
    #[repr(C)]
    pub struct Slots {
        words: [u64; 8],
    }
    impl Slots {
        /// 0x3c27d10
        #[inline(never)]
        pub fn remove_batch(&mut self, prefix: &[u8]) -> usize {
            black_box((self as *mut Self, prefix));
            0
        }
        /// 0x3c27a20
        #[inline(never)]
        pub fn remove_slot(&mut self, key: &(U256, Address)) -> bool {
            black_box((self as *mut Self, key));
            false
        }
        /// 0x3c287d0
        #[inline(never)]
        pub fn update(&mut self, key: &(U256, Address), value: &U256) {
            black_box((self as *mut Self, key, value));
        }
    }
}

#[repr(C)]
struct Db {
    head: [u64; 0x242],
    slots: slots::Slots,
}

impl Db {
    #[inline(never)]
    pub fn commit(&mut self, state: State) {
        #[cfg(not(neg_no_unwind))]
        check_width(1024);
        for (ref address, account) in state {
            if !account.is_touched() {
                continue;
            }
            if account.is_selfdestructed() {
                LazyLock::force(&build_mode::BUILD_MODE);
                self.remove_account(address);
                self.slots.remove_batch(&{ *address }.0);
                continue;
            }
            let record = put_account(self as *mut Self as *mut (), address, account.info);
            #[cfg(not(neg_record_by_value))]
            let empty = is_empty(&record);
            #[cfg(neg_record_by_value)]
            let empty = is_empty_by_value(record);
            if !empty {
                #[cfg(not(neg_slot_by_value))]
                for (key, ref slot) in account.storage {
                    let copy = *slot;
                    #[cfg(not(neg_no_closure))]
                    let changed = move || copy.is_changed();
                    #[cfg(neg_no_closure)]
                    let changed = || copy.is_changed();
                    if !changed() {
                        continue;
                    }
                    let present = slot.present;
                    let key = (key, *address);
                    if slot.present == [0; 4] {
                        self.slots.remove_slot(&key);
                    } else {
                        self.slots.update(&key, &present);
                    }
                }
                #[cfg(neg_slot_by_value)]
                for (key, slot) in account.storage {
                    if !slot.is_changed() {
                        continue;
                    }
                    let present = slot.present;
                    let key = (key, *address);
                    if slot.present == [0; 4] {
                        self.slots.remove_slot(&key);
                    } else {
                        self.slots.update(&key, &present);
                    }
                }
            }
        }
    }
}

// A block of its own: its symbol sorts after `commit`, whose unwind record is then not the last of the object.
impl Db {
    /// 0x3c27ba0
    #[inline(never)]
    fn remove_account(&mut self, who: &Address) -> bool {
        black_box((self as *mut Self, who));
        // #115 0x3c27ba0 drops the removed row through a pointer, which may unwind.
        drop(black_box(None::<Box<dyn Send>>));
        false
    }
}

#[inline]
#[cfg_attr(neg_record_by_value, allow(dead_code))]
fn is_empty(record: &Record) -> bool {
    let Record { balance, nonce, code_hash } = *record;
    balance == [0; 4] && nonce == 0 && code_hash == KECCAK_EMPTY
}
#[cfg(neg_record_by_value)]
#[inline]
fn is_empty_by_value(record: Record) -> bool {
    let Record { balance, nonce, code_hash } = record;
    balance == [0; 4] && nonce == 0 && code_hash == KECCAK_EMPTY
}

/// Harness only: calls the function, and gives `remove_batch` a second caller so that its length stays an argument.
pub fn keep() {
    let db: &mut Db = unsafe { &mut *black_box(std::ptr::null_mut()) };
    db.commit(black_box(State::default()));
    db.slots.remove_batch(black_box(&[1u8, 2][..]));
    black_box(&db.head);
}
