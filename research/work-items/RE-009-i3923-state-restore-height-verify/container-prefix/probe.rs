#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{CheckpointFormat, CheckpointPrefix::*, DecoderError, DecoderInput};
fn main() {
    for line in std::io::stdin().lines() {
        let bytes = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        CheckpointFormat::Rmp
            .decode_loaded(Ok::<_, ()>(bytes), |mut input| {
                let result = input.read_prefix();
                let DecoderInput::Rmp {
                    span_00, span_10, ..
                } = input
                else {
                    unreachable!()
                };
                let used = span_00.len() - span_10.len();
                assert_eq!(span_00[used..].as_ptr(), span_10.as_ptr());
                print!("{used} ");
                match result {
                    Ok(Map(n)) => println!("map {n}"),
                    Ok(Array(n)) => println!("array {n}"),
                    Err(DecoderError::Rmp([tag, word, ..])) => println!("err {tag} {word}"),
                    _ => panic!(),
                }
                Ok(())
            })
            .unwrap();
    }
}
