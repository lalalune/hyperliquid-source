// SPDX-License-Identifier: MIT
// Independent reconstruction of observed two-byte field output.
#[no_mangle]
/// # Safety
/// The input length must not exceed u32::MAX. Caller provenance is unresolved.
pub unsafe fn short_field(out: &mut [u8; 2], key: &[u8]) {
    // Explicit candidate precondition, not an established caller guarantee.
    unsafe { std::hint::assert_unchecked(key.len() <= u32::MAX as usize); }
    match key {
        b"ln" => { out[1]=0; out[0]=9; },
        b"R" => { out[1]=1; out[0]=9; },
        b"C" => { out[1]=2; out[0]=9; },
        b"P" => { out[1]=3; out[0]=9; },
        b"t" => { out[1]=4; out[0]=9; },
        b"no" => { out[1]=5; out[0]=9; },
        b"f" => { out[1]=6; out[0]=9; },
        b"r" => { out[1]=7; out[0]=9; },
        b"a" => { out[1]=8; out[0]=9; },
        b"s" => { out[1]=9; out[0]=9; },
        _ => { out[1]=10; out[0]=9; },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn expected(s: &[u8]) -> u8 {
        [(b"ln".as_slice(),0),(b"R",1),(b"C",2),(b"P",3),(b"t",4),
         (b"no",5),(b"f",6),(b"r",7),(b"a",8),(b"s",9)]
            .into_iter().find(|(k,_)| *k==s).map(|(_,v)|v).unwrap_or(10)
    }
    fn check(s: &[u8]) {
        assert!(s.len() <= u32::MAX as usize);
        let mut out=[0x55,0xaa];
        unsafe { short_field(&mut out,s); }
        assert_eq!(out,[9,expected(s)]);
    }
    #[test]
    fn exhaustive_short_keys() {
        check(&[]);
        for a in 0..=255u8 {
            check(&[a]);
            for b in 0..=255u8 {check(&[a,b]);}
        }
    }
    #[test]
    fn length_and_prefix_controls() {
        for n in 3..=1024 {check(&vec![b'a';n]);}
        for k in [b"ln".as_slice(),b"R",b"C",b"P",b"t",b"no",b"f",b"r",b"a",b"s"] {
            let mut extended=k.to_vec();extended.push(0);check(&extended);
            check(&k[..k.len()-1]);
        }
    }
}
