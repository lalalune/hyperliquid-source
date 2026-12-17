#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{DecoderError, RmpArgument};
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let [stage, word, ptr, len] = std::array::from_fn(|_| fields.next().unwrap());
        let bytes: Vec<_> = fields.map(|x| x as u8).collect();
        let header = [ptr.to_le_bytes(), len.to_le_bytes()].concat();
        let lookup = |addr| match addr {
            a if a == word => Some(header.as_slice()),
            a if a == ptr => Some(bytes.as_slice()),
            _ => None,
        };
        let result = DecoderError::Rmp([stage, word, 0, 0]).checkpoint_detail(|arg| {
            assert_eq!(arg, RmpArgument::Io(word));
            arg.borrowed_text(lookup).unwrap().into()
        });
        println!("{}", result.unwrap());
    }
}
