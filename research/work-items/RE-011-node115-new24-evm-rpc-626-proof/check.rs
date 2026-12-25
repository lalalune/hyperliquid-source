use reth_rpc_server_types::{rpc_err, to_raw_value};
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let data: Vec<_> = (1..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let value = match line.as_bytes()[0] {
            b's' => to_raw_value(std::str::from_utf8(&data).unwrap()).unwrap(),
            b'r' => {
                let err = rpc_err(3, "execution reverted", Some(&data));
                assert_eq!((err.code(), err.message()), (3, "execution reverted"));
                err.data().unwrap().clone()
            }
            _ => unreachable!(),
        };
        writeln!(out, "{}", value.get()).unwrap();
    }
    assert!(rpc_err(3, "execution reverted", None).data().is_none());
}
