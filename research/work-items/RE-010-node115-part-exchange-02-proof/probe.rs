use node115_abstraction_kind_decoder::{KeyError, Node115AbstractionKind, VARIANTS};

fn main() {
    for name in VARIANTS.into_iter().chain(["perp"]) {
        for byte in 0..=256u16 {
            let input = [b' ', byte as u8, b':', b'x'];
            let suffix = if byte == 256 { &input[..1] } else { &input[..] };
            let mut unread = suffix;
            let code = match Node115AbstractionKind::finish_json_key(name.as_bytes(), &mut unread) {
                Ok(kind) => format!("ok{}", kind.tag()),
                Err(KeyError::UnexpectedEnd) => "err3".into(),
                Err(KeyError::ExpectedColon) => "err6".into(),
                Err(KeyError::UnknownName) => "unknown".into(),
            };
            println!("{name} {byte} {code} {}", suffix.len() - unread.len());
        }
    }
}
