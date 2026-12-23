#[path = "../../../src/node115-action-admission-binding/envelope.rs"]
mod envelope;
use envelope::envelope_route;

fn main() {
    let signer = [0x35; 20];
    for outer in [0xb9, 0xba, 0xbb] {
        for inner in (0..=0xe2).chain([0x1_0000_00ba, 0x1_0000_0086, u64::MAX]) {
            for pos in 0..=20 {
                let mut compared = signer;
                if pos < 20 {
                    compared[pos] ^= 0x80;
                }
                let result = envelope_route(outer, inner, &signer, &compared);
                println!("{outer} {inner} {pos} {result:?}");
            }
        }
    }
}
