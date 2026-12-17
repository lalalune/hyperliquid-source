use node115_chain_name_codec::ChainName;
use std::io::{self, Read};

fn field<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
    let size = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    let (field, tail) = rest[4..].split_at(size);
    *rest = tail;
    field
}

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let input = field(&mut rest);
        let expected = field(&mut rest);
        let actual = match ChainName::from_bytes(input) {
            Some(chain) => {
                assert_eq!(
                    ChainName::try_from(std::str::from_utf8(input).unwrap()),
                    Ok(chain)
                );
                vec![chain.tag()]
            }
            None => match std::str::from_utf8(input) {
                Ok(text) => ChainName::try_from(text)
                    .unwrap_err()
                    .to_string()
                    .into_bytes(),
                Err(_) => Vec::new(),
            },
        };
        assert_eq!(actual, expected);
    }
}
