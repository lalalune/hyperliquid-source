use node115_claim_rewards::LedgerBackend;
fn main() {
    for n in -1i32..=5 {
        for mut script in 0..625 {
            let backend = LedgerBackend {
                name: "old".into(),
                buffer: (n >= 0).then(|| ((0..n as u8).collect::<Vec<_>>(), false, 7)),
                interval: 10.0,
                last_flush: None,
            };
            backend.retire(
                |name, _| {
                    assert_eq!(name, "old");
                    print!("o");
                    Ok::<_, i32>(7)
                },
                |file, bytes| {
                    assert_eq!(*file, 7);
                    assert_eq!(bytes, &(bytes[0]..n as u8).collect::<Vec<_>>());
                    print!("{}", bytes[0]);
                    let op = script % 5;
                    script /= 5;
                    match op {
                        0 => Ok(bytes.len()),
                        1 => Ok(1),
                        2 => Ok(0),
                        3 => Err(4),
                        _ => Err(5),
                    }
                },
                |file| println!("c{file}"),
            );
        }
    }
}
