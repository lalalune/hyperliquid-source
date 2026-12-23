include!("sink.rs");
use std::io::{Read, Write};

fn main() {
    let mut sink = EventSink {
        recorder_word: 0,
        mode_word: (1 << 63) + 2,
        block_number: 1,
        block_time: [1; 12],
        delay: true,
        queue: vec![],
    };
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut out = Vec::new();
    for row in input.chunks_exact(12) {
        let mut samples = [[0u8; 12], row.try_into().unwrap()].into_iter();
        let Delivery::Group { now, .. } = sink.send_timed(record(1), || samples.next().unwrap())
        else {
            panic!()
        };
        assert!(samples.next().is_none());
        out.extend_from_slice(&now);
    }
    std::io::stdout().write_all(&out).unwrap();
}
