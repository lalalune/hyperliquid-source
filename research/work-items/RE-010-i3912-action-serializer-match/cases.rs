pub fn exercise() {
    assert_eq!(std::mem::size_of::<Act>(), 240);
    assert_eq!(std::mem::size_of::<Tagged>(), 72);
    fn show(action: Act) {
        let index = action.index() as usize;
        let base = &action as *const _ as usize;
        for handle in [0, usize::MAX] {
            let event = dispatch(&action, handle);
            let tagged = event.context;
            assert_eq!(tagged.serializer, handle);
            let input = match event.input {
                Input::Unit(name) => {
                    assert_eq!(event.receiver, None);
                    name.to_string()
                }
                Input::Address(addr) => format!("self+{}", addr.checked_sub(base).unwrap()),
                Input::Spot(x) => format!("spot={x}"),
                Input::Stream(x, y) => format!("stream={x},{y}"),
            };
            if !matches!(event.input, Input::Unit(_)) {
                assert_eq!(event.receiver, Some(index));
            }
            println!(
                "{index} {} {} {} {} {input}",
                tagged.enum_name, tagged.variant_name, tagged.tag_key, tagged.wire_name
            );
        }
    }
    for i in 0..92 {
        show(sample(i));
    }
    for vote in votes() {
        show(Action::VoteGlobal(vote));
    }
    for x in [0, u32::MAX] {
        show(Action::SpotUser(x));
    }
    for data in [[u64::MAX, 0, 1], [0, u64::MAX, u64::MAX - 1]] {
        show(Action::ValidatorL1Stream(data));
    }
}
