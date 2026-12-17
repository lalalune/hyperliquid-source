// SPDX-License-Identifier: MIT
// Independent reconstruction of the observed leaf's two-byte output stores.
#![allow(dead_code)]
#[no_mangle]
pub fn settle_field(out: &mut [u8; 2], key: &str) {
    match key {
        "outcome" => {out[1]=0; out[0]=9;},
        "settleFraction" => {out[1]=1; out[0]=9;},
        "details" => {out[1]=2; out[0]=9;},
        "nameAndDescription" => {out[1]=3; out[0]=9;},
        "sideNames" => {out[1]=4; out[0]=9;},
        _ => {out[1]=5; out[0]=9;},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(s: &str, expected: u8) {
        let mut out = [0xa5, 0x5a];
        settle_field(&mut out, s);
        assert_eq!(out, [9, expected]);
    }
    #[test]
    fn observed_keys_and_byte_corruption() {
        for (s, expected) in [("outcome",0),("settleFraction",1),("details",2),
                              ("nameAndDescription",3),("sideNames",4)] {
            check(s, expected);
            for i in 0..s.len() {
                for replacement in 0u8..128 {
                    if replacement == s.as_bytes()[i] {continue;}
                    let mut b=s.as_bytes().to_vec(); b[i]=replacement;
                    check(std::str::from_utf8(&b).unwrap(),5);
                }
            }
            for end in 0..s.len() {check(&s[..end],5);}
            check(&format!("{s}\0"),5);
        }
    }
    #[test]
    fn length_boundaries_and_unicode() {
        for n in 0..256 {check(&"x".repeat(n),5);}
        for s in ["", "Outcome", "settlefraction", "é", "界界界", "\0", "sideNames\0"] {check(s,5);}
    }
}
