pub type UserResult = Result<indexmap::IndexMap<User, FeeUserState>, rmp_serde::decode::Error>;
#[no_mangle]
pub static USER_RESULT: unsafe fn(*mut UserResult) = std::ptr::drop_in_place::<UserResult>;
#[no_mangle]
pub static IO: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place::<std::io::Error>;

#[test]
fn release_result_arms() {
    for n in [0, 1, 7, 8, 15, 16, 17, 255] {
        let mut users = indexmap::IndexMap::new();
        for i in 0..n {
            let state = FeeUserState {
                r: None,
                f: None,
                m: L1Map(Store::Small(VecDeque::from([([i; 20], 0)]))),
                l: None,
                t: L1Map(Store::Large(BTreeMap::new())),
            };
            users.insert([i; 20], state);
        }
        assert_eq!(users.len(), usize::from(n));
        drop(UserResult::Ok(users));
    }
    for data in [&b""[..], &[0xc1], &[0xd9, 8, b'a']] {
        drop(UserResult::Err(rmp_serde::from_slice::<String>(data).unwrap_err()));
    }
}
