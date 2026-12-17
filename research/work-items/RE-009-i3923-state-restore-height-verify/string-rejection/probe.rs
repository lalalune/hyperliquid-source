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
                let prefix = result.unwrap();
                let Str(body) = prefix else { panic!() };
                let offset = body.as_ptr() as usize - span_00.as_ptr() as usize;
                let mut stored = None;
                let Some(DecoderError::Rmp([tag, a, b, c])) = prefix.string_rejection(|message| {
                    stored = Some(message);
                    16384
                }) else {
                    panic!()
                };
                if let Some(text) = stored {
                    assert_eq!(
                        (a, b, c),
                        (text.capacity() as u64, 16384, text.len() as u64)
                    );
                    print!("{used} {offset} {} {tag} 0 0 ", body.len());
                    for byte in text.bytes() {
                        print!("{byte:02x}");
                    }
                    println!();
                } else {
                    println!("{used} {offset} {} {tag} {a} {b} -", body.len());
                }
                Ok(())
            })
            .unwrap();
    }
}
