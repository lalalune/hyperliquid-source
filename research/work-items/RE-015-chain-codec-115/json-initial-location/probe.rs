use node115_chain_name_codec::JsonChain;
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let (header, tail) = rest.split_at(34);
        let n = u32::from_le_bytes(header[2..6].try_into().unwrap()) as usize;
        let m = u32::from_le_bytes(header[6..10].try_into().unwrap()) as usize;
        let (input, tail) = tail.split_at(n);
        let (expected, tail) = tail.split_at(m);
        rest = tail;
        let result = JsonChain::from(std::str::from_utf8(input).unwrap());
        let base = &result as *const JsonChain;
        // SAFETY: repr(u8) places an initialized discriminant at offset zero.
        assert_eq!(unsafe { *base.cast::<u8>() }, header[0]);
        assert_eq!(std::mem::size_of_val(&result), 16);
        let address = match &result {
            JsonChain::Name(name) => {
                assert_eq!([name.tag()], expected);
                std::ptr::from_ref(name).addr()
            }
            JsonChain::Error(error) => {
                use node115_chain_name_codec::JsonChainError;
                assert_eq!(std::mem::size_of::<JsonChainError>(), 40);
                assert_eq!(std::mem::offset_of!(JsonChainError, code), 0);
                assert_eq!(std::mem::offset_of!(JsonChainError, message), 8);
                assert_eq!(std::mem::offset_of!(JsonChainError, line), 24);
                assert_eq!(std::mem::offset_of!(JsonChainError, column), 32);
                for (value, bytes) in [error.code, error.line, error.column]
                    .into_iter()
                    .zip(header[10..].chunks_exact(8))
                {
                    assert_eq!(value.to_le_bytes(), bytes);
                }
                assert_eq!(error.message.as_bytes(), expected);
                std::ptr::from_ref(error).addr()
            }
        };
        assert_eq!(address - base.addr(), header[1] as usize);
    }
}
