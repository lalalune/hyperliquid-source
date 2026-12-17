use node115_nonce_key_decode::{
    sequence::{read_array, ArrayError::*, SequenceError::Tuple},
    tuple::{Failure, TupleError},
};
fn main() {
    let input = br#"[["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",[0,1]]]!"#;
    for mode in 0..=255 {
        for depth in 0..=255 {
            let tag = match read_array(input, mode, depth, &mut Vec::new()) {
                Err(DepthZero) => 'Z',
                Err(DepthOne) => 'D',
                Err(Body(Tuple(TupleError::DepthOne))) => 'T',
                Err(Body(Tuple(TupleError::List(Failure::DepthOne)))) => 'L',
                Ok((r, n))
                    if r.len() == 1
                        && r[0].key == [170; 20]
                        && r[0].values == [0, 1]
                        && n + 1 == input.len() =>
                {
                    'S'
                }
                other => panic!("{other:?}"),
            };
            print!("{tag}");
        }
        println!();
    }
    for byte in 0..=255 {
        let tag = match read_array(&[byte, b'[', b']'], 0, 2, &mut Vec::new()) {
            Ok((r, 3)) if r.is_empty() => 'W',
            Err(ExpectedOpen) => 'E',
            Err(Body(Tuple(TupleError::DepthOne))) => 'O',
            other => panic!("{other:?}"),
        };
        print!("{tag}");
    }
    println!();
}
