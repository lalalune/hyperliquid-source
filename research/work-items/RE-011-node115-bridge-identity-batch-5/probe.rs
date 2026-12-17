#[global_allocator]
static J: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod token {
    pub enum Token {
        Address([u8; 20]),
        FixedBytes(Vec<u8>),
        Bytes(Vec<u8>),
        Int([u64; 4]),
        Uint([u64; 4]),
        Bool(bool),
        String(String),
        FixedArray(Vec<Token>),
        Array(Vec<Token>),
        Tuple(Vec<Token>),
    }
}
use token::Token;
unsafe extern "Rust" {
    safe fn encode_abi(pair: &[Token]) -> Vec<u8>;
}
#[inline]
fn tokens(pair: &([u8; 20], [u8; 32])) -> Vec<Token> {
    vec![Token::Address(pair.0), Token::FixedBytes(pair.1.to_vec())]
}
#[no_mangle]
pub fn pair(pair: &([u8; 20], [u8; 32])) -> Vec<u8> {
    encode_abi(&tokens(pair))
}
