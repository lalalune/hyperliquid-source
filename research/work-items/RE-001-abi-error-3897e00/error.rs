use alloy_sol_types::{abi, sol_data::String as Text, Error};

type Item = (A, Text);

#[cold]
#[inline(never)]
fn invalid_tuple<T: SolType>(token: &T::Token<'_>) -> Error {
    #[cold]
    fn explain(input: &[u8], name: &'static str) -> Error {
        Error::TypeCheckFail {
            expected_type: name.into(),
            data: const_hex::encode(input),
        }
    }

    let encoded = abi::encode(token);
    explain(&encoded, T::SOL_NAME)
}

#[inline(never)]
fn d_38d3490(input: &[u8]) -> Option<(Address, String)> {
    abi_decode(|| {
        let token = abi::decode_sequence::<<Item as SolType>::Token<'_>>(input)?;
        if !Item::valid_token(&token) {
            return Err(invalid_tuple::<Item>(&token));
        }
        Ok(Item::detokenize(token))
    })
}
