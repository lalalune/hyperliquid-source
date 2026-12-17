use dex_registry::registry::{admission::AssetRequest, asset::AssetRecord};
use std::io::{self, Read, Write};

fn main() {
    let record = AssetRecord {
        name: b"xyz:A".to_vec(),
        flag: 0,
        key: 50,
        decimals: 4,
    };
    let mut buf = vec![0; 0x42af];
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    for _ in 0..1024 {
        input.read_exact(&mut buf).unwrap();
        let req = AssetRequest::from_exchange(&buf, "xyz", &record, "1").unwrap();
        output
            .write_all(&[u8::from(req.rules.require_flag), req.rules.kind])
            .unwrap();
        output.write_all(&req.stamp).unwrap();
    }
}
