use node115_slice20_equal::{tag95_records::Fault, tag95_tracker::compare_and_cleanup};
use std::io::{self, Read};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut bytes = &data[..];
    while !bytes.is_empty() {
        let n = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
        let mut effects = vec![];
        let result = compare_and_cleanup(
            &bytes[72..72 + n],
            bytes[8..40].try_into().unwrap(),
            bytes[40..72].try_into().unwrap(),
            &mut |a, b| effects.extend([a, b, 0]),
        );
        let status = match result {
            Ok(v) => u64::from(v),
            Err(Fault::Call(pc)) => pc,
            Err(e) => panic!("{e:?}"),
        };
        print!("{status}");
        for v in effects {
            print!(" {v}");
        }
        println!();
        bytes = &bytes[72 + n..];
    }
}
