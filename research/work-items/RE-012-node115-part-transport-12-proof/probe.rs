#[path = "../../../src/node115-listener-prefix/dispatch.rs"]
mod dispatch;
use dispatch::{BodyDecoder::*, body_decoder};
use node115_listener_prefix::decode_prefix;

fn main() {
    for kind in (0u32..=7).chain([250, 256, u32::MAX]) {
        let mut bytes = vec![0; 20];
        if kind <= 250 {
            bytes.push(kind as u8);
        } else {
            bytes.push(252);
            bytes.extend(kind.to_le_bytes());
        }
        bytes.push(99);
        let p = decode_prefix(bytes).unwrap();
        assert_eq!(p.kind, kind);
        assert_eq!(p.charged, 24);
        assert_eq!(p.body(), [99]);
        match body_decoder(&p) {
            Ok(decoder) => {
                let dest = match decoder {
                    Kind0 => 0x232bd60,
                    Kind1 => 0x2e3c6c0,
                    Kinds2To4 => 0x2cd7830,
                    Kind5 => 0x2706b60,
                    Kind6 => 0x2706fa0,
                };
                println!("{kind} {dest:#x}");
            }
            Err(e) => println!(
                "{kind} {} {} {} {}",
                e.type_name,
                e.allowed.start(),
                e.allowed.end(),
                e.found
            ),
        }
    }
}
