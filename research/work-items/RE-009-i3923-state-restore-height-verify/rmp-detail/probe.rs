#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{DecoderError, RmpArgument};
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let row = std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        let result = DecoderError::Rmp(row).rmp_detail(|arg| match arg {
            RmpArgument::Io(word) => format!("IO({word})"),
            RmpArgument::Marker([tag, data]) => format!("Marker({tag},{data})"),
            RmpArgument::Text { handle, len } => format!("Text({handle},{len})"),
        });
        println!("{}", result.unwrap());
    }
}
