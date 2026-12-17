#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use restore::{
    CheckpointFormat, CheckpointPrefix::*, CheckpointScalar::*, DecoderError, DecoderInput,
};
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
                    Ok(Scalar(value)) => {
                        let (kind, bits) = match value {
                            Null => ("null", 0),
                            Bool(b) => ("bool", b as u64),
                            U8(v) => ("u8", v as u64),
                            U16(v) => ("u16", v as u64),
                            U32(v) => ("u32", v as u64),
                            U64(v) => ("u64", v),
                            I8(v) => ("i8", v as u8 as u64),
                            I16(v) => ("i16", v as u16 as u64),
                            I32(v) => ("i32", v as u32 as u64),
                            I64(v) => ("i64", v as u64),
                            F32Bits(v) => ("f32", v as u64),
                            F64Bits(v) => ("f64", v),
                        };
                        println!("{kind} {bits}");
                    }
                    Err(DecoderError::Rmp([tag, word, ..])) => println!("err {tag} {word}"),
                    _ => panic!(),
                }
                Ok(())
            })
            .unwrap();
    }
}
