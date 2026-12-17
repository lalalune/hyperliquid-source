use node115_nonce_key_decode::sequence::tracker::{read_object, ObjectError::*};
use std::io::{self, BufRead};
fn tag(x: &[u8], mode: u8, depth: u8) -> u8 {
    match read_object(x, mode, depth, &mut vec![], |field, s, _, _| {
        (s.first() == Some(&(b'0' + field.map_or(5, |k| k as u8)))).then_some(1)
    }) {
        Ok(_) => 0,
        Err(ExhaustedInObject) => 3,
        Err(ExhaustedAfterComma) => 5,
        Err(ExpectedComma) => 8,
        Err(ExpectedKey) => 17,
        Err(TrailingComma) => 21,
        Err(Header(_)) => 30,
        Err(Missing(f)) => 40 + f as u8,
        Err(DepthZero) => 50,
        Err(DepthOne) => 24,
        Err(Nonce(_)) => 60,
        x => panic!("{x:?}"),
    }
}
fn main() {
    let mut results = vec![];
    for prefix in [b"{".as_slice(), br#"{"x":5"#] {
        let mut x = prefix.to_vec();
        x.extend([0, 0]);
        for v in 0..=u16::MAX {
            x[prefix.len()..].copy_from_slice(&v.to_be_bytes());
            results.push(tag(&x, 0, 3));
        }
    }
    for mode in 0..=255 {
        for depth in 0..=255 {
            results.push(tag(
                br#"{"agent_to_user":2,"address_to_nonce_set":[],"user_to_main_agent":0}"#,
                mode,
                depth,
            ));
        }
    }
    for line in io::stdin().lock().lines() {
        results.push(tag(line.unwrap().as_bytes(), 0, 3));
    }
    std::fs::write("work/object-tags", results).unwrap();
}
