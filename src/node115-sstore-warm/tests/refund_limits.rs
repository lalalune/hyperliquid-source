use node115_sstore_warm::*;

const ADDRESS: Address = [0x35; 20];
const KEY: Word = [7; 4];

#[test]
fn dirty_restore_distinguishes_negation_from_addition_overflow() {
    // Restore a nonzero original after a clear. Only the high limb is set.
    let original = [0, 0, 0, 1 << 63];
    for (clear, restore, result, refund) in [
        (i64::MIN, -1, Err(Fault::RefundNegation), 0),
        (i64::MIN + 1, 0, Ok(Status::Success), i64::MAX),
        (i64::MIN + 1, 1, Err(Fault::RefundDeltaAddition), 0),
        (1, i64::MIN + 1, Ok(Status::Success), i64::MIN),
        (1, i64::MIN, Err(Fault::RefundDeltaAddition), 0),
    ] {
        let mut h = Host {
            reserve_enabled: true,
            ..Host::default()
        };
        h.accounts.entry(ADDRESS).or_default().slots.insert(
            KEY,
            Slot {
                original,
                current: [0; 4],
                transaction_id: 0,
                warm: true,
            },
        );
        let mut i = Interpreter {
            address: ADDRESS,
            stack: vec![original, KEY],
            is_static: false,
            spec: 7,
            gas_remaining: 10000,
            reserve: 0,
            host_spent: 0,
            refund: 0,
        };
        let p = GasParams {
            fixed: 100,
            set: 2000,
            reset: 500,
            clear_refund: clear,
            sentry: 230,
            restore_zero: 1900,
            restore_nonzero: restore,
            host_reserve: 800,
        };
        assert_eq!(execute(&mut i, &mut h, p), result);
        assert_eq!((i.gas_remaining, i.refund), (9900, refund));
        assert_eq!(h.accounts[&ADDRESS].slots[&KEY].current, original);
        assert_eq!(
            h.journal,
            [
                Journal::Touched { address: ADDRESS },
                Journal::StorageChanged {
                    address: ADDRESS,
                    key: KEY,
                    previous: [0; 4],
                },
            ]
        );
    }
}
