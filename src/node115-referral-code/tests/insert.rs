use node115_referral_code::{
    index::{
        insert::{register, Outcome::*},
        vacant::Copies,
    },
    volume::SnapshotError::*,
    RegistrationReply,
};
use std::collections::BTreeMap;

#[test]
fn paired_commit_and_rejections() {
    let mut state = [0; 0x138];
    let mut reward = [0; 0xc0];
    reward[0xa0] = 1;
    reward[0xa8] = 3;
    reward[0xb8] = 1;
    let mut row = vec![0; 56];
    row[8..16].copy_from_slice(&1000000u64.to_le_bytes());
    state[0xf8] = 3;
    state[0x100] = 1;
    state[0x120] = 2;
    let mut m = BTreeMap::from([(1, vec![0; 312]), (2, vec![0; 143]), (3, row)]);
    let copies = Copies {
        key: 1000,
        value: 2000,
    };
    let action = |s: &mut [u8], mem: &mut BTreeMap<_, _>, user, code| {
        register(s, [user; 20], code, Some(&reward), mem, copies)
    };
    let original = m.clone();
    assert_eq!(action(&mut state, &mut m, 5, "é"), Ok(NeedsGrowthOrTree));
    state[0x118] = 3;
    let before = state;
    assert_eq!(action(&mut state, &mut m, 5, "é"), Err(Truncated));
    assert_eq!((state, &m), (before, &original));
    m.get_mut(&2).unwrap().push(0);
    let ok = Ok(Reply(RegistrationReply {
        tag: 14,
        error: None,
    }));
    assert_eq!(action(&mut state, &mut m, 5, "é"), ok);
    assert_eq!(m[&1000], "é".as_bytes());
    assert_eq!(m[&1000], m[&2000]);
    let stable = (state, m.clone());
    let reject = |e| {
        Ok(Reply(RegistrationReply {
            tag: 15,
            error: Some(e),
        }))
    };
    assert_eq!(action(&mut state, &mut m, 5, "é"), reject(0xa8));
    assert_eq!(action(&mut state, &mut m, 9, "é"), reject(0xa7));
    assert_eq!(action(&mut state, &mut m, 9, "x"), Err(InvalidLayout));
    assert_eq!((state, m.clone()), stable);
    assert_eq!(action(&mut state, &mut m, 9, ""), ok);
    assert_eq!(m.len(), 5);
}
