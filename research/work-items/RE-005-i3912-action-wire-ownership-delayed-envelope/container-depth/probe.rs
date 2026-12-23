use node115_signed_action_four_field::delayed_json::{
    read_envelope, EnvelopeError::*, Error, ObjectError,
};
use std::{borrow::Cow, num::NonZeroU8};

fn main() {
    for budget in 0..=255 {
        for b in 0..=255 {
            let mut s = vec![b];
            s.extend_from_slice(match b {
                b'[' => b"0]",
                b'{' => br#""id":0}"#,
                _ => b"\n",
            });
            let result = read_envelope(
                &s,
                NonZeroU8::new(budget),
                |s| {
                    assert!(s.starts_with(br#""id""#));
                    Ok((Cow::Borrowed(&s[1..3]), 4))
                },
                |field, rest, depth| {
                    assert_eq!(rest[0], b'0');
                    Err((field.unwrap(), depth.map_or(0, NonZeroU8::get)))
                },
            );
            match result {
                Err(Syntax(code)) => println!("syntax {}", code as u8),
                Err(UnexpectedInput(x)) => println!("other {x}"),
                Err(Sequence(Error::Child(_, (f, n)))) => println!("array {f:?} {n}"),
                Err(Object(ObjectError::Value(_, (f, n)))) => println!("map {f:?} {n}"),
                err => panic!("{err:?}"),
            }
        }
    }
}
