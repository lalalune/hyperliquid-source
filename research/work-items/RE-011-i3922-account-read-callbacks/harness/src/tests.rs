use super::*;
use std::mem::offset_of;
use std::sync::atomic::AtomicU64;

const WORDS: [u64; 4] = [0x0102030405060708, 0x1112131415161718, 0x2122232425262728, 0x3132333435363738];

fn fixture(result: Result<Option<Account>, DbError>, state: [u64; 4], tracked: bool) -> Lock {
    let tracking = Tracking { samples: [0; 30], writer: AtomicU64::new(1), origin: Instant::now() };
    let chain = Chain { prefix: [0; 0x1c78], state: sampler::State { opaque: state }, table: Table { result } };
    Lock {
        prefix: [0; 5],
        tracking: tracked.then_some(tracking),
        rest: [0; 174],
        sample: false,
        enabled: false,
        inner: RwLock::new(State { opaque: [0; 138], chain: Box::new(chain), tail: [0; 3] }),
    }
}
fn account_of(balance: U256, nonce: u64) -> Account {
    Account { balance, nonce, code_hash: B256::repeat_byte(9) }
}
fn read_balance(l: &Lock, address: Address) -> U256 {
    let mut out = U256::MAX;
    balance(&mut out, Capture { lock: l, address: &address, site: &[0; 3] });
    out
}
fn read_nonce(l: &Lock) -> u64 {
    transaction_count(Capture { lock: l, address: &Address::ZERO, site: &[0; 3] })
}
#[test]
fn layout() {
    assert_eq!(offset_of!(Lock, inner), 0x6a8);
    assert_eq!(offset_of!(Lock, enabled), 0xb20);
    assert_eq!(offset_of!(State, chain) + offset_of!(Lock, inner) + 8, 0xb00);
    assert_eq!(offset_of!(Chain, state), 0x1c78);
    assert_eq!(offset_of!(Chain, table), 0x1c98);
    assert_eq!(offset_of!(Account, balance), 0);
    assert_eq!(offset_of!(Account, nonce), 0x40);
}
#[test]
fn balance_boundaries_and_absence() {
    for tracked in [false, true] {
        for b in [U256::ZERO, U256::from(1), U256::from_limbs(WORDS), U256::MAX] {
            let l = fixture(Ok(Some(account_of(b, 7))), [0; 4], tracked);
            assert_eq!(read_balance(&l, Address::ZERO), b);
            assert_eq!(read_nonce(&l), 7);
            assert!(l.inner.try_write().is_some());
        }
        let l = fixture(Ok(None), [0; 4], tracked);
        assert_eq!((read_balance(&l, Address::ZERO), read_nonce(&l)), (U256::ZERO, 0));
        let l = fixture(Err(DbError::Backend("fixture".into())), [0; 4], tracked);
        assert_eq!((read_balance(&l, Address::ZERO), read_nonce(&l)), (U256::ZERO, 0));
        assert!(l.inner.try_write().is_some());
    }
}
#[test]
fn storage_returns_big_endian_words() {
    let mut expected = [0u8; 32];
    for (chunk, word) in expected.chunks_mut(8).zip(WORDS.iter().rev()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    for tracked in [false, true] {
        let l = fixture(Ok(None), WORDS, tracked);
        for slot in [Slot::Hash(B256::repeat_byte(3)), Slot::Number(U256::from(3))] {
            let mut out = B256::ZERO;
            storage(&mut out, StorageCapture { lock: &l, address: &Address::ZERO, slot: &slot, site: &[0; 3] });
            assert_eq!(out.0, expected);
        }
        assert!(l.inner.try_write().is_some());
    }
}
#[test]
fn both_selector_forms_name_the_same_slot() {
    let n = U256::from_limbs(WORDS);
    assert_eq!(Slot::Hash(B256::from(n)).as_b256(), Slot::Number(n).as_b256());
    assert_eq!(U256::from_be_bytes(Slot::Number(n).as_b256().0), n);
}
#[test]
fn lookup_unwind_releases_guard() {
    for tracked in [false, true] {
        let l = fixture(Ok(None), [0; 4], tracked);
        let read = || read_balance(&l, Address::repeat_byte(255));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).is_err());
        assert!(l.inner.try_write().is_some());
    }
}
