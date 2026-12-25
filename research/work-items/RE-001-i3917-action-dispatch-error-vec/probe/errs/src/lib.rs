pub enum Error {
    Text(String),
    Io(std::io::Error),
    Wide([u128; 6]),
    Nested(Box<Error>, String),
}

const _: () = assert!(std::mem::size_of::<Error>() == 0x70);

#[inline(never)]
pub fn one(e: Error) -> Vec<Error> {
    vec![e]
}
