#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::DecoderError;
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let (stage, word, status) = (next(), next(), next() as i32);
        let result = DecoderError::Rmp([stage, word, 0, 0]).checkpoint_detail_with_os(
            |code, buf| {
                assert_eq!(code, (word >> 32) as i32);
                for (i, field) in fields.enumerate() {
                    buf[i] = field.parse().unwrap();
                }
                status
            },
            |_| unreachable!(),
        );
        println!("{}", result.unwrap_or_default());
    }
}
