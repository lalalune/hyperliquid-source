#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{CheckpointFormat, CheckpointPrefix::*, DecoderError, DecoderInput};
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let depth = fields.next().unwrap().parse().unwrap();
        let bytes = fields.map(|s| s.parse().unwrap()).collect();
        CheckpointFormat::Rmp
            .decode_loaded(Ok::<_, ()>(bytes), |mut input| {
                if let DecoderInput::Rmp { word_22, .. } = &mut input {
                    *word_22 = depth;
                }
                assert!(matches!(input.read_root_prefix(|_| panic!()), Ok(Map(_))));
                let result = input.read_root_key();
                let DecoderInput::Rmp {
                    span_00,
                    span_10,
                    word_22,
                    ..
                } = input
                else {
                    unreachable!()
                };
                let used = span_00.len() - span_10.len();
                assert_eq!(span_00[used..].as_ptr(), span_10.as_ptr());
                print!("{used} {word_22} ");
                match result {
                    Ok(key) => println!("{key:?}"),
                    Err(DecoderError::Rmp([tag, word, ..])) => println!("err {tag} {word}"),
                    _ => panic!(),
                }
                Ok(())
            })
            .unwrap();
    }
}
