include!("../../../../src/node115-claim-rewards/tests/rolling.rs");

fn main() {
    let mut event = record(1);
    event.state_bytes[..4].copy_from_slice(&24u32.to_le_bytes());
    for (year, short) in [(2023u32, 1), (2024, 0)] {
        for ordinal in 1..=366 - short {
            let day = year << 13 | ordinal << 4 | short << 3;
            for h in 0..=25u32 {
                let mut now = [0; 12];
                now[..4].copy_from_slice(&day.to_le_bytes());
                now[4..8].copy_from_slice(&(h * 3600).to_le_bytes());
                let mut w = ImmediateWriter {
                    slot: Some(WriterSlot {
                        backend: String::new(),
                        period: 0,
                        flags: [u8::from(h != 25), 0],
                    }),
                    last: [0; 12],
                    post_enabled: false,
                };
                assert!(w.write_rolling(
                    "a/",
                    now,
                    &event,
                    str::to_owned,
                    |slot, t, line| {
                        assert_eq!(t, now);
                        assert_eq!(line.last(), Some(&10));
                        println!("{}", slot.as_ref().unwrap().backend);
                    },
                    || panic!(),
                    |_| panic!()
                ));
            }
        }
    }
}
