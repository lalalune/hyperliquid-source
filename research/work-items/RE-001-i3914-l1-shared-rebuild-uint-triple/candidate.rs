// Independently authored, MIT. Only Uint encoding is implemented.
#![allow(dead_code)]
// Variant positions and payload layout follow the observed native ABI.
pub enum Token {
    Address([u8;20]), FixedBytes(Vec<u8>), Bytes(Vec<u8>), Int([u64;4]),
    Uint([u64;4]), Bool(bool), String(String),
    FixedArray(Vec<Token>), Array(Vec<Token>), Tuple(Vec<Token>),
}
#[inline(never)]
pub fn encode(tokens: &[Token]) -> Vec<u8> {
    let mut result=Vec::with_capacity(tokens.len()*32);
    for token in tokens {
        match token {
            Token::Uint(limbs) => for limb in limbs.iter().rev() {result.extend_from_slice(&limb.to_be_bytes());},
            _ => panic!("outside recovered Uint profile"),
        }
    }
    result
}
#[inline]
fn limbs(x:u64)->[u64;4] { let mut a=[0;4]; a[0]=x; a }
#[inline(never)]
#[no_mangle]
pub fn uint_triple(input: &[u64;3]) -> Vec<u8> {
    let tokens=vec![Token::Uint(limbs(input[0])),Token::Uint(limbs(input[1])),Token::Uint(limbs(input[2]))];
    encode(&tokens)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundary_triples() {
        let values=[0,1,127,128,255,256,65535,65536,u32::MAX as u64,1u64<<32,u64::MAX];
        for a in values {for b in values {for c in values {
            let got=uint_triple(&[a,b,c]);assert_eq!(got.len(),96);
            for (word,value) in got.chunks_exact(32).zip([a,b,c]) {
                assert_eq!(&word[..24],&[0;24]);assert_eq!(u64::from_be_bytes(word[24..].try_into().unwrap()),value);
            }
        }}}
    }
    #[test]
    fn all_bit_positions_and_order() {
        for lane in 0..3 {for bit in 0..64 {
            let mut values=[0;3];values[lane]=1<<bit;
            let got=uint_triple(&values);
            let mut expected=vec![0u8;96];expected[lane*32+31-bit/8]=1<<(bit%8);
            assert_eq!(got,expected);
        }}
        assert_ne!(uint_triple(&[1,2,3]),uint_triple(&[3,2,1]));
    }
    #[test]
    fn observed_layout() {
        assert_eq!(std::mem::size_of::<Token>(),40);
        assert_eq!(std::mem::align_of::<Token>(),8);
        let t=Token::Uint([0x123456789abcdef0,0,0,0]);
        // Read only initialized discriminant/payload bytes, never enum padding.
        let p=&t as *const Token as *const u8;
        unsafe {assert_eq!(*p,4);assert_eq!(*(p.add(8) as *const u64),0x123456789abcdef0);}
    }
    #[test]
    #[should_panic(expected="outside recovered Uint profile")]
    fn rejects_unimplemented_variants() {encode(&[Token::Bool(false)]);}
}
