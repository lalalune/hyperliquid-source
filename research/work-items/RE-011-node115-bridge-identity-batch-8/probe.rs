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
#[no_mangle]
pub fn message_tokens(messages: Vec<[u8; 32]>) -> Token {
    Token::Array(
        messages
            .into_iter()
            .map(|h| Token::FixedBytes(h.to_vec()))
            .collect(),
    )
}
