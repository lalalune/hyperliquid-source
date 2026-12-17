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
    safe fn encode_abi(tokens: &[Token]) -> Vec<u8>;
}
type A = [u8; 20];
type U = [u64; 4];
trait Elem {
    fn into_token(self) -> Token;
}
impl Elem for A {
    fn into_token(self) -> Token {
        Token::Address(self)
    }
}
impl Elem for U {
    fn into_token(self) -> Token {
        Token::Uint(self)
    }
}
impl<T: Elem> Elem for Vec<T> {
    fn into_token(self) -> Token {
        Token::Array(self.into_iter().map(Elem::into_token).collect())
    }
}
impl Elem for u64 {
    #[inline(always)]
    fn into_token(self) -> Token {
        let mut v = [0; 4];
        v[0] = self;
        Token::Uint(v)
    }
}
impl Elem for String {
    fn into_token(self) -> Token {
        Token::String(self)
    }
}
type Update = (String, U, Vec<A>, Vec<A>, Vec<U>);
type Unlock = (String, U, Vec<A>, Vec<A>, Vec<U>, u64);
#[inline]
fn update_tokens(t: Update) -> Vec<Token> {
    vec![
        t.0.into_token(),
        t.1.into_token(),
        t.2.into_token(),
        t.3.into_token(),
        t.4.into_token(),
    ]
}
#[inline]
fn unlock_tokens(t: Unlock) -> Vec<Token> {
    vec![
        t.0.into_token(),
        t.1.into_token(),
        t.2.into_token(),
        t.3.into_token(),
        t.4.into_token(),
        t.5.into_token(),
    ]
}
#[no_mangle]
pub fn update(t: Update) -> Vec<u8> {
    encode_abi(&update_tokens(t))
}
#[no_mangle]
pub fn unlock(t: Unlock) -> Vec<u8> {
    encode_abi(&unlock_tokens(t))
}
