use ethabi::Token;
#[inline(never)]
pub fn enc(t: &[Token]) -> Vec<u8> { ethabi::encode(t) }
fn main() { let v: Vec<Token> = std::env::args().map(|a| Token::String(a)).collect(); let r = enc(&v); println!("{}", r.len()); }
