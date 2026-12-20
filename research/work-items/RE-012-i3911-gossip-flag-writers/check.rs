// Appended to the original transfer tests in the temporary program.
#[test]
fn canonical_flags_are_scalar_tokens() {
    assert_eq!(size_of::<Flag>(), 1);
    assert_eq!(std::mem::align_of::<Flag>(), 1);
    for (value, token) in [(true, "true"), (false, "false")] {
        let flag = Flag::from(value);
        assert_eq!(serde_json::to_string(&flag).unwrap(), token);
        assert_eq!(serde_json::to_string_pretty(&flag).unwrap(), token);
        assert_eq!(usize::from(value) ^ 5, token.len());
    }
}

#[test]
fn two_hours_of_greetings() {
    let mut liner = sink("greetings.jsonl");
    for n in 0..=u8::MAX {
        let ip = Ipv4Addr::new(192, 0, 2, n);
        let stamp = if n < 128 {
            "2024-02-29T23:59:59.001"
        } else {
            "2024-03-01T00:00:00"
        };
        let now: NaiveDateTime = stamp.parse().unwrap();
        for send_abci in [false, true] {
            for _group in 0..=1 {
                greeting_at(
                    &mut liner,
                    now,
                    Record((HELLO, NodeIp(ip), Flag::from(send_abci))),
                );
            }
        }
    }
    drop(liner);
    let data = fs::read("greetings.jsonl").unwrap();
    assert_eq!(data, fs::read("runtime.jsonl").unwrap());
    assert_eq!(data.iter().filter(|&&x| x == 10).count(), 1024);
    println!("1024 greetings {} bytes", data.len());
}
