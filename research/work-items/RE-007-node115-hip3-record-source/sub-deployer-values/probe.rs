use node115_hip3_disabled_record::write_sub_deployer_value;
use std::io::{self, Read};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut data = data.as_slice();
    while !data.is_empty() {
        let n = data[0] as usize;
        let row = data[1..33].try_into().unwrap();
        let nodes = &data[33..33 + 328 * n];
        data = &data[33 + 328 * n..];
        let mut bytes = Vec::new();
        let ok = write_sub_deployer_value(
            row,
            |id| {
                nodes
                    .chunks_exact(328)
                    .nth(usize::try_from(id).ok()?.checked_sub(1)?)
            },
            |s| bytes.extend_from_slice(s),
        );
        if ok.is_some() {
            for b in bytes {
                print!("{b:02x}");
            }
        }
        println!();
    }
}
