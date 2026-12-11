use node115_base::lock_id::{
    held::{HELD, HeldRow, Identity},
    snapshot::snapshot,
};
use std::panic::catch_unwind;

#[test]
fn copies_all_rows_and_leaves_the_source_borrow_state_intact() {
    assert!(snapshot(&HELD).is_empty());
    HELD.with_borrow_mut(|rows| {
        for i in 0..3 {
            rows.push(HeldRow {
                identity: Identity {
                    bytes: b"same",
                    word: i as u32,
                    token: i,
                },
                context: [i, u64::MAX, 0],
            });
        }
        assert!(catch_unwind(|| snapshot(&HELD)).is_err());
    });
    let mut copy = HELD.with_borrow(|_| snapshot(&HELD));
    assert_eq!(copy.len(), 3);
    for (i, row) in copy.iter().enumerate() {
        assert_eq!(row.identity.bytes, b"same");
        assert_eq!(row.identity.word, i as u32);
        assert_eq!(row.identity.token, i as u64);
        assert_eq!(row.context, [i as u64, u64::MAX, 0]);
    }
    copy[0].context = [9; 3];
    copy.pop();
    HELD.with_borrow_mut(|rows| {
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].context, [0, u64::MAX, 0]);
        rows.clear();
    });
    assert_eq!(copy.len(), 2);
}
