//! Offline cursor for a fresh storage reader on MessagePack string markers.
#[allow(dead_code)]
mod string_result;

#[derive(Debug, PartialEq)]
pub enum Failure {
    MissingMarker,
    Length,
    Payload,
    Visitor(String),
}

/// Unsupported markers leave the cursor untouched. On a complete header,
/// retain truncated bodies but consume complete ones before visitation.
pub fn read_string(input: &mut &[u8]) -> Option<Result<[u64; 4], Failure>> {
    let Some((&marker, rest)) = input.split_first() else {
        return Some(Err(Failure::MissingMarker));
    };
    let length = match marker {
        0xa0..=0xbf => {
            *input = rest;
            usize::from(marker & 31)
        }
        0xd9..=0xdb => {
            let width = 1 << (marker - 0xd9);
            let Some((header, body)) = rest.split_at_checked(width) else {
                *input = &rest[rest.len()..];
                return Some(Err(Failure::Length));
            };
            *input = body;
            let mut length = [0; 4];
            length[4 - width..].copy_from_slice(header);
            u32::from_be_bytes(length) as usize
        }
        _ => return None,
    };
    let Some((value, suffix)) = input.split_at_checked(length) else {
        return Some(Err(Failure::Payload));
    };
    *input = suffix;
    Some(string_result::string_payload(value).map_err(Failure::Visitor))
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let mut cursor = bytes.as_slice();
        let result = read_string(&mut cursor);
        let consumed = bytes.len() - cursor.len();
        assert_eq!(cursor.as_ptr(), bytes[consumed..].as_ptr());
        print!("{consumed}|");
        match result {
            None => println!("outside"),
            Some(Ok(word)) => println!("{word:?}"),
            Some(Err(Failure::Visitor(reason))) => println!("{reason}"),
            Some(Err(reason)) => println!("{reason:?}"),
        }
    }
}
