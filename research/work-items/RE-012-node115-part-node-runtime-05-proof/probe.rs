use node115_cli_validators::validate_chain;
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = data.as_slice();
    while let Some((&len, tail)) = rest.split_first() {
        let (input, next) = tail.split_at(len.into());
        println!("{}", validate_chain(input).err().unwrap_or("OK"));
        rest = next;
    }
}
