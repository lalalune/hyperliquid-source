use rewards::*;

fn record(n: u8) -> ClaimEvent {
    EventState {
        tag: 0,
        word_08: 0,
        word_28: 0,
        bytes_60: [0; 12],
        mode_170a: 0,
    }
    .record(
        [n; 20],
        (0, n as u64),
        &[Metadata {
            decimals: 0,
            width: 0,
        }],
        &LabelContext {
            before_tokens: [0; 3],
            tokens: vec![],
            after_tokens: [0; 3],
            book: (),
        },
        |_, _, _, _| unreachable!(),
        |_, _| Ok::<_, ()>(None),
    )
    .unwrap()
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let mut next = || args.next().unwrap();
        let mut sink = EventSink {
            recorder_word: next(),
            mode_word: next(),
            block_number: 17,
            block_time: [0xaa; 12],
            delay: false,
            queue: vec![],
        };
        sink.block_time[..4].copy_from_slice(&(next() as u32).to_le_bytes());
        sink.delay = next() != 0;
        let fails = next() != 0;
        let mut calls = 0;
        let mut adjusted = false;
        let out = sink.send(
            record(42),
            || {
                calls += 1;
                [calls; 12]
            },
            |time| {
                assert_eq!(time, [2; 12]);
                adjusted = true;
                (!fails).then_some([3; 12])
            },
        );
        let (route, now) = match out {
            Delivery::Disabled => ("off", [0; 12]),
            Delivery::Buffered => {
                assert_eq!(sink.queue[0].quantity, 42.);
                ("push", [0; 12])
            }
            Delivery::MissingBlockTime => ("skip", [0; 12]),
            Delivery::Immediate { now, event } => {
                assert_eq!(event.quantity, 42.);
                ("single", now)
            }
            Delivery::Group {
                now,
                block,
                time,
                event,
            } => {
                assert_eq!((block, time, event.quantity), (17, sink.block_time, 42.));
                ("group", now)
            }
        };
        print!(
            "{} {} {} {} ",
            route,
            calls,
            adjusted as u8,
            sink.queue.len()
        );
        for b in now {
            print!("{b:02x}");
        }
        println!();
    }
}
