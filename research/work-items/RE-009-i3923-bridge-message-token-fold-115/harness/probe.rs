//! RE-009 #3923 (MIT). Element conversion of the RE-011-node115-bridge-identity-batch-8 model in three spellings.
//! node #115 0x3d3a240 is the IntoIter fold of the Vec::from / into forms; the to_vec form (batch-8 probe) differs.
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
pub fn v_to_vec(m: Vec<[u8; 32]>) -> Token { Token::Array(m.into_iter().map(|h| Token::FixedBytes(h.to_vec())).collect()) }
#[no_mangle]
pub fn v_from(m: Vec<[u8; 32]>) -> Token { Token::Array(m.into_iter().map(|h| Token::FixedBytes(Vec::from(h))).collect()) }
#[no_mangle]
pub fn v_into(m: Vec<[u8; 32]>) -> Token { Token::Array(m.into_iter().map(|h| Token::FixedBytes(h.into())).collect()) }
