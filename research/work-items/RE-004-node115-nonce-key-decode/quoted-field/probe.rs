use node115_nonce_key_decode::quoted::{read_key, FieldError};

fn main() {
    let mut scratch = Vec::new();
    for lead in 0..=255u8 {
        let mut cursor = 0;
        let code = match read_key(&[lead], &mut cursor, &mut scratch) {
            Err(FieldError::Exhausted) => 5,
            Err(FieldError::String(code)) => code,
            Err(FieldError::ExpectedQuote) => 0,
            other => panic!("{other:?}"),
        };
        println!("{lead} {cursor} {code}");
    }
}
