use cexpr::{expr::{macro_definition, EvalResult}, token::{Kind, Token}};
use nom::{character::streaming::one_of, combinator::complete, multi::many1, Err, IResult};
use std::num::Wrapping;

fn decimal(s: &[u8]) -> IResult<&[u8], char> {
    one_of("0123456789")(s)
}

fn main() {
    for arg in std::env::args().skip(1) {
        let (key, text) = arg.split_once('=').unwrap();
        let input = text.as_bytes();
        assert!(matches!(many1(decimal)(input), Err(Err::Incomplete(_))));
        let (tail, digits) = many1(complete(decimal))(input).unwrap();
        assert!(tail.is_empty());
        let number = digits.into_iter().collect::<String>().parse::<i64>().unwrap();
        let tokens = [
            Token::from((Kind::Identifier, key.as_bytes())),
            Token::from((Kind::Literal, input)),
        ];
        let (rest, (name, value)) = macro_definition(&tokens).unwrap();
        assert!(rest.is_empty() && name == key.as_bytes());
        assert!(matches!(value, EvalResult::Int(Wrapping(n)) if n == number));
        println!("{key} {number}");
    }
}
