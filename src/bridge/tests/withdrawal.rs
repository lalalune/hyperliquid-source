use bridge::state::{record_withdrawal, WithdrawalStore};
use bridge::{BridgeRequestKey, WithdrawalMutationRequest};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::LazyLock;

#[derive(Default)]
struct Store {
    balance: u64,
    inserted: Option<(BridgeRequestKey, WithdrawalMutationRequest)>,
}

impl WithdrawalStore for Store {
    type Error = u16;

    fn insert_request(
        &mut self,
        key: &BridgeRequestKey,
        request: &WithdrawalMutationRequest,
    ) -> Result<(), u16> {
        if self.inserted.is_some() {
            return Err(0x9e);
        }
        self.inserted = Some((key.clone(), request.clone()));
        Ok(())
    }

    fn balance(&mut self) -> &mut u64 {
        &mut self.balance
    }
}

#[test]
fn debit_precedes_mode_initialization_even_if_initialization_panics() {
    static MODE: LazyLock<String> = LazyLock::new(|| panic!("mode initialization"));
    let mut store = Store {
        balance: u64::MAX,
        inserted: None,
    };
    let recipient = std::array::from_fn(|i| i as u8);
    let error = catch_unwind(AssertUnwindSafe(|| {
        record_withdrawal(&mut store, [0xff; 20], &recipient, u64::MAX, 42, &MODE);
    }))
    .unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"mode initialization"));
    assert_eq!(store.balance, 0);
    let (key, request) = store.inserted.unwrap();
    assert_eq!(key.address, [0xff; 20]);
    assert_eq!(key.word, 42);
    assert_eq!(request.recipient, recipient);
    assert_eq!(request.amount, u64::MAX);
}

#[test]
fn underflow_keeps_insertion_and_duplicate_skips_debit() {
    static MODE: LazyLock<String> = LazyLock::new(String::new);
    let mut store = Store {
        balance: 7,
        inserted: None,
    };
    for amount in [8, 1] {
        let error = catch_unwind(AssertUnwindSafe(|| {
            record_withdrawal(&mut store, [1; 20], &[2; 20], amount, 3, &MODE);
        }))
        .unwrap_err();
        let message = error.downcast_ref::<String>().unwrap();
        if amount == 8 {
            assert_eq!(message, "bridge2 withdrawal balance bug");
        } else {
            assert_eq!(message, "called `Result::unwrap()` on an `Err` value: 158");
        }
        assert_eq!(store.balance, 7);
        assert_eq!(store.inserted.as_ref().unwrap().1.amount, 8);
        assert!(LazyLock::get(&MODE).is_none());
    }
}

#[test]
fn zero_and_positive_debits_force_the_cell() {
    static MODE: LazyLock<String> = LazyLock::new(String::new);
    for amount in [0, 3] {
        let mut store = Store {
            balance: 7,
            inserted: None,
        };
        record_withdrawal(&mut store, [1; 20], &[2; 20], amount, 3, &MODE);
        assert!(LazyLock::get(&MODE).is_some());
        assert_eq!(store.balance, 7 - amount);
    }
}
