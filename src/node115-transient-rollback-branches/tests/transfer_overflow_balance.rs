use std::collections::BTreeMap;
use node115_transient_rollback_branches::rehash::{
    Guard,
    reserve::{
        AddressSeeds, CheckpointOwner, Image, JournalImage, LogDrop, RestoreState, TransientImages,
        frame::{Account, Transfer, Undo, revert_account},
    },
};

#[test]
fn transfer_overflow_does_not_debit_sender_balance() {
    let mut from = Account {
        address: [1; 20],
        balance: [10, 0, 0, 0],
        flags: 0,
    };
    let mut to = Account {
        address: [2; 20],
        balance: [u64::MAX; 4],
        flags: 0,
    };
    let mut rows = [[0u8; 88]; 3];
    let mut owner = CheckpointOwner {
        depth: 0,
        logs: &[],
        log_len: 0,
        secondary_len: 0,
        journal: JournalImage {
            records: &[],
            length: 0,
            spec: 3,
        },
    };
    let mut frame = owner.enter_frame().unwrap();
    let status = frame.transfer(&mut from, &mut to, [1, 0, 0, 0], &mut rows);
    assert_eq!(status, Transfer::Overflow);

    let mut outer_rows = [[0u8; 64]; 0];
    let mut outer_controls = [0u8; 0];
    let mut images = TransientImages {
        outer: Image {
            control: 0,
            rows: &mut outer_rows,
            guard: Guard {
                controls: &mut outer_controls,
                growth_left: 0,
                items: 0,
            },
        },
        inner: BTreeMap::new(),
    };
    let mut state = RestoreState {
        seeds: AddressSeeds { table: 0, shared: 0 },
        table_address: 0,
        stack_address: 0,
        tls_word: 0,
        load_bias: 0,
    };
    let undo = Undo {
        images: &mut images,
        state: &mut state,
        allocate: |_, _| None,
        release: |_| {},
        drop_log: |_: LogDrop<'_>| Ok(()),
        other: |row: &[u8; 88], modern: bool| {
            revert_account(&mut [&mut from, &mut to], row, modern).map_err(|_| ())
        },
    };
    let res = frame.finish_transfer(status, undo).unwrap();
    assert!(matches!(res, Err(0x30)));
    assert_eq!(from.balance, [10, 0, 0, 0]);
    assert_eq!(to.balance, [u64::MAX; 4]);
    assert_eq!(from.flags, 0);
    assert_eq!(to.flags, 0);
}
