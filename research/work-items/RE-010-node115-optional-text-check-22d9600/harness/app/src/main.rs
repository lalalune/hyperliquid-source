//! Check of an optional text. The node has two copies of the function; here they are two modules with the same source.
#![forbid(unsafe_code)]
use ext::{check, Error};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;

pub struct Unvalidated(pub String);

macro_rules! copy {
    ($name:ident) => {
        mod $name {
            use super::*;
            fn text_of(text: &Option<Unvalidated>) -> Result<Option<&String>, Error> {
                text.as_ref()
                    .map(|text| {
                        check(&text.0)?;
                        Ok(&text.0)
                    })
                    .transpose()
            }
            #[inline(never)]
            pub fn validated(text: Option<Unvalidated>) -> Result<Option<String>, Error> {
                text_of(&text)?;
                Ok(text.map(|text| text.0))
            }
        }
    };
}
copy!(first);
copy!(second);

fn main() {
    let argument = || std::env::args().nth(1).map(Unvalidated);
    black_box((first::validated(argument()).is_ok(), second::validated(argument()).is_ok()));
}
