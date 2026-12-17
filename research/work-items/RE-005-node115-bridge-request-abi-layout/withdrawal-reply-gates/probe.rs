use node115_bridge_request_abi::withdrawal_reply;
use std::io::{self, Read, Write};

fn main() {
    let mut rows = Vec::new();
    io::stdin().read_to_end(&mut rows).unwrap();
    let mut out = io::stdout().lock();
    for row in rows.chunks_exact(153) {
        let mut output = [0xcc; 112];
        let mut called = false;
        let payload = withdrawal_reply(
            row[..20].try_into().unwrap(),
            row[20..41].try_into().unwrap(),
            || {
                called = true;
                row[41..].try_into().unwrap()
            },
            &mut output,
        );
        out.write_all(&[called as u8, payload.is_some() as u8])
            .unwrap();
        out.write_all(&output).unwrap();
        out.write_all(&payload.unwrap_or_default()).unwrap();
    }
}
