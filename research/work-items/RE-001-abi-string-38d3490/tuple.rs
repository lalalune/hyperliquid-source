#[inline(never)]
fn d_38d3490(input: &[u8]) -> Option<(Address, String)> {
    abi_decode(|| {
        let token = abi::decode_sequence::<<Item as SolType>::Token<'_>>(input)?;
        validate::<Item>(&token)?;
        Ok(extract(&token))
    })
}

fn validate<T: SolType>(token: &T::Token<'_>) -> Result<(), Error> {
    if T::valid_token(token) {
        Ok(())
    } else {
        Err(invalid_tuple::<T>(token))
    }
}

fn extract(token: &<Item as SolType>::Token<'_>) -> (Address, String) {
    let text = Text::detokenize(token.1);
    (A::detokenize(token.0), text)
}

use alloy_sol_types::{abi, sol_data::String as Text, Error};

type Item = (A, Text);

#[cold]
#[inline(never)]
fn invalid_tuple<T: SolType>(token: &T::Token<'_>) -> Error {
    let encoded = abi::encode(token);
    render::explain(&encoded, T::SOL_NAME)
}

mod render {
    use super::Error;

    #[cold]
    pub(super) fn explain(input: &[u8], name: &'static str) -> Error {
        Error::TypeCheckFail {
            expected_type: name.into(),
            data: const_hex::encode(input),
        }
    }
}
