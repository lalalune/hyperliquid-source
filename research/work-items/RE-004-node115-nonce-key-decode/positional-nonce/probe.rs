use node115_nonce_key_decode::sequence::{
    read_positional_nonce, ArrayError, PositionalError::*, SequenceError::*,
};

fn main() {
    let mut scratch = Vec::new();
    let mut tags = String::new();
    for a in 0..=255 {
        for b in 0..=255 {
            let input = [a, b, b'[', b']', b']'];
            tags.push(match read_positional_nonce(&input, 0, 2, &mut scratch) {
                Ok((v, n)) if v.is_empty() => char::from_digit(n as u32, 10).unwrap(),
                Err(Separator(ExpectedComma)) => 'C',
                Err(Separator(TrailingComma)) => 'T',
                Err(Value(ArrayError::ExpectedOpen)) => 'O',
                Err(Value(ArrayError::Body(_))) => 'B',
                other => panic!("{input:?} {other:?}"),
            });
        }
    }
    println!("{tags}");
}
