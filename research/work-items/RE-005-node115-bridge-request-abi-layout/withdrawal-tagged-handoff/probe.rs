use node115_bridge_request_abi::prepare_withdrawal;
use std::io::{self, Read, Write};
fn main() {
    let mut rows = Vec::new();
    io::stdin().read_to_end(&mut rows).unwrap();
    let mut out = io::stdout().lock();
    for row in rows.chunks_exact(240) {
        let mut output = [0xcc; 112];
        let value = prepare_withdrawal(
            row[..128].try_into().unwrap(),
            &[0; 20],
            &[0; 21],
            || row[128..].try_into().unwrap(),
            |_| true,
            &mut output,
        )
        .unwrap();
        assert_eq!(output, [0xcc; 112]);
        out.write_all(&value.keys.outer.native_prefix()).unwrap();
        out.write_all(&value.keys.nested.native_prefix()).unwrap();
        out.write_all(&value.tagged).unwrap();
        out.write_all(&value.auxiliary).unwrap();
    }
}
