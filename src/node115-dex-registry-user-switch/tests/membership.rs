// RE-010 #3920. Only the zero and one entry cases are resolved locally.
#[repr(C)]
pub struct EntryPrefix {
    fields: [u8; 128],
    user: [u8; 20],
}

#[no_mangle]
pub fn singleton_matches(entry: &EntryPrefix, user: &[u8; 20]) -> bool {
    entry.user == *user
}

pub fn membership(entries: &[EntryPrefix], user: &[u8; 20]) -> Option<bool> {
    match entries {
        [] => Some(false),
        [one] => Some(singleton_matches(one, user)),
        _ => None, // Separate table probe.
    }
}

#[test]
fn every_bit_matters() {
    let user = std::array::from_fn(|i| (i * 13) as u8);
    let entry = || EntryPrefix {
        fields: [0xff; 128],
        user,
    };
    assert_eq!(membership(&[], &user), Some(false));
    assert_eq!(membership(&[entry()], &user), Some(true));
    assert_eq!(membership(&[entry(), entry()], &user), None);
    for bit in 0..160 {
        let mut changed = user;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(membership(&[entry()], &changed), Some(false));
    }
}
