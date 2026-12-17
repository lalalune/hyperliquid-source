use referral::index::insert::{occupied::modify, ModifyOutcome::*};
use referral::Status::*;
for i in 0..64usize {
    let user = [2 * i as u8 + 1; 20];
    let ids = Copies {
        key: 4000 + 256 * i as u64,
        value: 4128 + 256 * i as u64,
    };
    let before = (state, m.clone());
    let taken = if i == 0 {
        String::from(char::from(3))
    } else {
        format!("z{:02}", i - 1)
    };
    assert_eq!(
        modify(&mut state, user, &taken, 7, &mut m, ids, [None; 2]),
        Ok(Complete(CodeTaken))
    );
    assert_eq!((state, m.clone()), before);
    let name = format!("z{i:02}");
    assert_eq!(
        modify(
            &mut state,
            user,
            &name,
            u64::MAX - i as u64,
            &mut m,
            ids,
            [None; 2]
        ),
        Ok(Complete(Accepted))
    );
    assert!(!m.contains_key(&(1000 + 8 * i as u64)) && !m.contains_key(&(1004 + 8 * i as u64)));
    assert_eq!(m[&ids.key], name.as_bytes());
    assert_eq!(m[&ids.value], name.as_bytes());
}
for b in &state[248..] {
    print!("{b:02x}")
}
for id in [30, 31, 32, 33, 34, 35, 36, 24] {
    for b in &m[&id] {
        print!("{b:02x}")
    }
}
println!();
