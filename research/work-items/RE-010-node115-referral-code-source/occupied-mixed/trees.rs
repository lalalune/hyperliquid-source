use referral::index::insert::occupied::modify;
let before = (h, m.clone());
for i in 0..2000 {
    let (user, code) = pair(i);
    let ids = Copies {
        key: 300000,
        value: 300016,
    };
    assert_eq!(
        modify(
            &mut h,
            user,
            &pair((i + 1) % 2000).1,
            99,
            &mut m,
            ids,
            [None; 2]
        ),
        Ok(Complete(Status::CodeTaken))
    );
    for name in [&code[..], "other"] {
        assert_eq!(
            modify(&mut h, user, name, 99, &mut m, ids, [None; 2]),
            Ok(NeedsStorageOrTree)
        );
    }
}
assert_eq!((h, m), before);
println!("2000 foreign owners rejected, 4000 unsupported writes unchanged");
