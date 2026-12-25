use cexpr::{expr::{macro_definition, EvalResult}, token::{Kind, Token}};
use std::num::Wrapping;

fn main() {
    let name = std::env::args().nth(1).unwrap();
    let mut tokens = vec![Token::from((Kind::Identifier, name.as_bytes()))];
    assert!(macro_definition(&tokens).is_err());
    tokens.push(Token::from((Kind::Literal, &b"1"[..])));
    let (rest, (id, value)) = macro_definition(&tokens).unwrap();
    assert!(rest.is_empty() && id == name.as_bytes());
    assert!(matches!(value, EvalResult::Int(Wrapping(1))));
    println!("cexpr {name} empty=error literal-control=Int(1)");
}
