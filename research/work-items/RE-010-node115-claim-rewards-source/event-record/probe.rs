use rewards::*;

fn main() {
    let labels = LabelContext {
        before_tokens: [0; 3],
        tokens: vec![],
        after_tokens: [0; 3],
        book: (),
    };
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let mut next = || input.next().unwrap();
        let state = EventState {
            tag: next() as u32,
            mode_170a: next() as u8,
            word_08: next(),
            word_28: next(),
            bytes_60: core::array::from_fn(|i| 64 + i as u8),
        };
        let mut called = false;
        let event = state
            .record(
                core::array::from_fn(|i| i as u8),
                (0, 125),
                &[Metadata {
                    width: 2,
                    decimals: 0,
                }],
                &labels,
                |m, a, b, c| {
                    called = true;
                    context::event_context(m, a, b, c)
                },
                |_, _| Ok::<_, ()>(None),
            )
            .unwrap();
        assert_eq!(event.recipients.len(), 1);
        print!(
            "{} {} {} {} ",
            called as u8,
            event.tag(),
            event.label,
            event.quantity.to_bits()
        );
        for byte in event.recipients[0]
            .iter()
            .chain(&event.context)
            .chain(&event.state_bytes)
        {
            print!("{byte:02x}");
        }
        println!();
    }
}
