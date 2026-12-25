// System allocator only. The test executable never links the ABI shim.
fn header(marker: u8, words: usize) -> Prefix {
    Prefix {
        payload: Payload {
            words: vec![[0; 32]; words],
            rest: [0; 35],
        },
        a: [11; 4],
        b: [22; 4],
        last: marker,
    }
}
fn main() {
    use std::io::BufRead;
    let config = Configuration { limit: None };
    std::panic::set_hook(Box::new(|_| {}));
    for case in std::io::stdin().lock().lines() {
        let line = case.unwrap();
        let args = line
            .split_whitespace()
            .map(|v| v.parse::<usize>().unwrap())
            .collect::<Vec<_>>();
        let [mode, n, initial] = args[..] else {
            panic!()
        };
        if mode == 0 {
            let more = (n != usize::MAX).then(|| (header(251, n), Extra([65536, 0, 0, 0])));
            let left = Pair {
                pad: [0; 2],
                first: header(1, 0),
                more,
            };
            let right = Second {
                pad: [0; 2],
                entries: Vec::new(),
            };
            let mut e = Size::new(
                SizeWriter {
                    bytes_written: initial,
                },
                config,
            );
            let status = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tuple(&(&left, &right), &mut e).unwrap()
            }));
            println!(
                "{} {}",
                if status.is_ok() { "ok" } else { "overflow" },
                e.writer.bytes_written
            );
        } else {
            let parts = Arc::new((0..initial).map(|i| i as u8).collect::<Vec<_>>());
            let rows = (n != usize::MAX).then(|| {
                Rows(
                    (0..n)
                        .map(|i| Row {
                            prefix: header(250 + (i % 2) as u8, i),
                            body: if i == 0 {
                                vec![Arc::new(vec![]), parts.clone(), parts.clone()]
                            } else {
                                vec![]
                            },
                        })
                        .collect(),
                )
            });
            let bytes = encode_to_vec_ref(&Opt(rows), config).unwrap();
            print!("{} ", bytes.capacity());
            for byte in bytes {
                print!("{byte:02x}");
            }
            println!();
        }
    }
}
