use node115_sstore_warm::*;

const KEY: Word = [7, 8, 9, 10];
fn store(host: &mut Host, address: Address, new: Word, gas: u64) -> Status {
    let mut i = Interpreter {
        address,
        stack: vec![new, KEY],
        is_static: false,
        spec: 7,
        gas_remaining: gas,
        reserve: 0,
        host_spent: 0,
        refund: 0,
    };
    let p = GasParams {
        fixed: 1,
        set: 20,
        reset: 10,
        clear_refund: 2,
        sentry: 0,
        restore_zero: 3,
        restore_nonzero: 4,
        host_reserve: 0,
    };
    execute(&mut i, host, p).unwrap()
}
fn fixture(address: Address) -> Host {
    let mut host = Host::default();
    let a = host.accounts.entry(address).or_default();
    a.flags = 0xa1;
    a.slots.insert(
        KEY,
        Slot {
            original: [1, 2, 3, 4],
            current: [1, 2, 3, 4],
            transaction_id: 0,
            warm: true,
        },
    );
    host
}
#[test]
fn nested_repeated_key_and_post_write_oog() {
    let address = [7; 20];
    let mut h = fixture(address);
    let before = h.clone();
    assert_eq!(store(&mut h, address, [11; 4], 1), Status::OutOfGas);
    assert_eq!(h.journal.len(), 2);
    assert_eq!(h.accounts[&address].slots[&KEY].current, [11; 4]);
    let outer = h.clone();
    for new in [[12; 4], [13; 4]] {
        assert_eq!(store(&mut h, address, new, 50), Status::Success);
    }
    for mark in [usize::MAX, 4, 2] {
        let expected = if mark == 2 { outer.clone() } else { h.clone() };
        h.revert_storage(mark, 7);
        assert_eq!(h, expected);
    }
    h.revert_storage(0, 7);
    assert_eq!(h, before);
}
#[test]
fn special_touch_is_exact_and_does_not_skip_slot_restore() {
    for spec in [2, 3, 255] {
        for byte in 0..20 {
            let mut address = [0; 20];
            address[byte] = 3;
            let mut h = fixture(address);
            let mut expected = h.clone();
            if byte == 19 && spec >= 3 {
                expected.accounts.get_mut(&address).unwrap().flags |= 4;
            }
            h.accounts.get_mut(&address).unwrap().flags |= 4;
            h.journal.push(Journal::Touched { address });
            h.journal.push(Journal::StorageChanged {
                address,
                key: KEY,
                previous: [1, 2, 3, 4],
            });
            h.accounts
                .get_mut(&address)
                .unwrap()
                .slots
                .get_mut(&KEY)
                .unwrap()
                .current = [0; 4];
            h.revert_storage(0, spec);
            assert_eq!(h, expected);
        }
    }
}
