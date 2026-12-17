#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{CheckpointFormat, DecoderInput};

fn main() {
    for format in [CheckpointFormat::Rmp, CheckpointFormat::Other] {
        for len in [
            None,
            Some(0),
            Some(1),
            Some(31),
            Some(32),
            Some(33),
            Some(4096),
        ] {
            let loaded = len.map(|n| vec![0xff; n]).ok_or("skip");
            let original = loaded.as_ref().ok().map(|v| v.as_ptr());
            let result = format.decode_loaded(loaded, |input| {
                let span = |bytes: &[u8]| {
                    assert_eq!(Some(bytes.as_ptr()), original);
                    bytes.len()
                };
                Ok(match input {
                    DecoderInput::Rmp {
                        span_00,
                        span_10,
                        byte_20,
                        word_22,
                        byte_24,
                        argument,
                    } => format!(
                        "rmp {} {} {byte_20} {word_22} {byte_24} {argument}",
                        span(span_00),
                        span(span_10)
                    ),
                    DecoderInput::Other {
                        span_00,
                        words_10: [a, b],
                        span_20,
                    } => format!("other {} {a} {b} {}", span(span_00), span(span_20)),
                })
            });
            println!("{}", result.as_deref().unwrap_or_else(|e| e));
        }
    }
}
