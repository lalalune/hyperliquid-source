pub fn exercise() {
    assert_eq!(std::mem::size_of::<Act>(), 240);
    assert_eq!(std::mem::size_of::<Check>(), 112);
    fn show(action: Act) {
        let slot = action.index() as usize;
        let error = std::array::from_fn(|i| (i as u8).wrapping_add(slot as u8));
        for mode in 0..7 {
            let sig = Sig {
                addr: &action as *const _ as usize,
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
            let result = dispatch(&action, 3, &[21; 20], &[41; 20], &[12; 45], &sig);
            let (typed, agent) = sig.calls.get();
            assert_eq!(typed, u8::from(fallback::has_typed_payload_check(slot)));
            let (tag, data): (u16, &[u8]) = match &result {
                Ok(address) => (418, address),
                Err(Failure::First(bytes)) => (0, bytes),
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
        show(sample(i));
    }
    for vote in votes() {
        show(Action::VoteGlobal(vote));
    }
}
