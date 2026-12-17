use node115_chain_name_codec::TaggedChain;
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let (header, tail) = rest.split_at(10);
        let n = u32::from_le_bytes(header[2..6].try_into().unwrap()) as usize;
        let m = u32::from_le_bytes(header[6..].try_into().unwrap()) as usize;
        let (input, tail) = tail.split_at(n);
        let (expected, tail) = tail.split_at(m);
        rest = tail;
        let result = TaggedChain::from(std::str::from_utf8(input).unwrap());
        let base = &result as *const TaggedChain;
        // SAFETY: repr(u8) places an initialized discriminant at offset zero.
        assert_eq!(unsafe { *base.cast::<u8>() }, header[0]);
        assert_eq!(std::mem::size_of_val(&result), 32);
        let address = match &result {
            TaggedChain::Name(name) => {
                assert_eq!([name.tag()], expected);
                std::ptr::from_ref(name).addr()
            }
            TaggedChain::Message(text) => {
                assert_eq!(text.as_bytes(), expected);
                std::ptr::from_ref(text).addr()
            }
        };
        assert_eq!(address - base.addr(), header[1] as usize);
    }
}
