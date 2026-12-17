use node115_nonce_key_decode::sequence::{read_sequence_body, SequenceError::*};
fn main() {
    let mut scratch = Vec::new();
    for index in 0..20 {
        for byte in 0..=255u8 {
            let mut key = [0u8; 20];
            key[index] = byte;
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            let body =
                format!(r#"["0000000000000000000000000000000000000000",[1]],["{hex}",[2]]]"#);
            match read_sequence_body(body.as_bytes(), 0, 3, true, &mut scratch) {
                Ok((v, n))
                    if n + 1 == body.len()
                        && v.len() == 2
                        && v[1].key == key
                        && v[0].values == [1]
                        && v[1].values == [2] =>
                {
                    print!("S")
                }
                Err(DuplicateKey) => print!("D"),
                other => panic!("{other:?}"),
            }
        }
        println!();
    }
    for first in [false, true] {
        for byte in 0..=255u8 {
            let tag = match read_sequence_body(&[byte, b']'], 0, 3, first, &mut scratch) {
                Ok((v, n)) if v.is_empty() => char::from(b'0' + n as u8),
                Err(TrailingComma) => 'C',
                Err(ExpectedComma) => 'E',
                Err(Tuple(_)) => 'T',
                other => panic!("{other:?}"),
            };
            print!("{tag}");
        }
        println!();
    }
}
