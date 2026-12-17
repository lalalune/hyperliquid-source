pub fn exercise() {
    assert_eq!(std::mem::size_of::<Act>(), 240);
    assert_eq!(std::mem::size_of::<Check>(), 112);
    assert_eq!(std::mem::size_of::<Reply>(), 112);
    assert_eq!(std::mem::offset_of!(Suffix, nonce), 16);

    fn show(action: Act, expected: u64, embedded: u64) {
        let slot = action.index() as usize;
        if let Action::AgentSendAsset(data) = &action {
            data[18].set(embedded);
        }
        let suffix = Suffix {
            pre: [12; 16],
            nonce: expected,
        };
        let error = std::array::from_fn(|i| (i as u8).wrapping_add(slot as u8));
        for mode in 0..7 {
            let sig = Sig {
                addr: &action as *const _ as usize,
                suffix: &suffix as *const _ as usize,
                slot,
                typed: match mode {
                    0 => Ok(Some([0; 20])),
                    1 => Ok(Some([7; 20])),
                    3 => Err(Failure::First(error)),
                    4 => Err(Failure::Last(error)),
                    _ => Ok(None),
                },
                agent: match mode {
                    5 => Err(Failure::First(error)),
                    6 => Err(Failure::Last(error)),
                    _ => Ok([9; 20]),
                },
                calls: std::cell::Cell::new((0, 0)),
            };
            let result = dispatch(&action, 3, &suffix, &sig);
            let (typed, agent) = sig.calls.get();
            assert_eq!(
                typed,
                u8::from(fallback::has_typed_payload_check(slot) || slot == 52)
            );
            let (tag, data): (u16, &[u8]) = match &result {
                Ok(address) => (418, address),
                Err(Failure::First(bytes)) => (0, bytes),
                Err(Failure::BadNonce(false)) => (96, &[0]),
                Err(Failure::BadNonce(true)) => panic!("unexpected nonce payload"),
                Err(Failure::Last(bytes)) => (417, bytes),
            };
            print!("{slot} {mode} {typed} {agent} {tag} ");
            for byte in data {
                print!("{byte:02x}");
            }
            println!();
        }
    }
    for i in 0..92 {
        show(sample(i), 0, 0);
    }
    for vote in votes() {
        show(Action::VoteGlobal(vote), 0, 0);
    }
    for (expected, embedded) in [
        (u64::MAX, u64::MAX),
        (0, u64::MAX),
        (u64::MAX, 0),
        (0, 1 << 63),
        (1 << 63, 0),
        (0, 1),
        (1, 0),
    ] {
        show(sample(81), expected, embedded);
    }
}
