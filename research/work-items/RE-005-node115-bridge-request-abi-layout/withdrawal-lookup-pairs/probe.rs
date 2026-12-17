use node115_bridge_request_abi::WithdrawalKeys;
use std::io::{self, Read, Write};

fn main() {
    let mut rows = Vec::new();
    io::stdin().read_to_end(&mut rows).unwrap();
    let mut out = io::stdout().lock();
    for row in rows.chunks_exact(128) {
        let keys = WithdrawalKeys::from_caller(row.try_into().unwrap()).unwrap();
        out.write_all(&keys.outer.native_prefix()).unwrap();
        out.write_all(&keys.nested.native_prefix()).unwrap();
    }
}
