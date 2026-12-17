#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{CheckpointFormat, DecoderError, DecoderInput, RootDispatch::*};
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
                let mut text = String::new();
                let result = input.seek_exchange(|s| {
                    text = s;
                    16384
                });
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
                    Ok(MapExchange { remaining }) => println!("map {remaining}"),
                    Ok(ArrayExchange { remaining }) => println!("array {remaining}"),
                    Err(DecoderError::Rmp([6, cap, 16384, n])) => {
                        assert_eq!((cap, n), (text.capacity() as u64, text.len() as u64));
                        println!("owned {text}");
                    }
                    Err(DecoderError::Rmp([tag, ..])) if tag & 255 == 2 => println!("marker {tag}"),
                    Err(DecoderError::Rmp([8, ..])) => println!("depth"),
                    Err(DecoderError::Rmp([tag, word, ..])) => println!("err {tag} {word}"),
                    Ok(DeferredKey { pairs }) => println!("deferred {pairs}"),
                    _ => panic!(),
                }
                Ok(())
            })
            .unwrap();
    }
}
