use node115_nonce_key_decode::sequence::{ArrayError, MemberError::*, NonceField};
fn main() {
    let name = "address_to_nonce_set";
    for i in 0..name.len() {
        for ch in 0..128 {
            let s = format!("{}\\u{ch:04x}{}\":[]", &name[..i], &name[i + 1..]);
            let tag = match NonceField::default().read_member(s.as_bytes(), 0, 2, &mut Vec::new()) {
                Ok(Some(n)) if n == s.len() => 'Y',
                Ok(None) => 'N',
                other => panic!("{other:?}"),
            };
            print!("{tag}");
        }
        println!();
    }
    for seen in [false, true] {
        for byte in 0..=255 {
            let mut f = NonceField::default();
            let mut scratch = Vec::new();
            if seen {
                assert_eq!(
                    f.read_member(br#"address_to_nonce_set":[]"#, 0, 2, &mut scratch),
                    Ok(Some(24))
                );
            }
            let mut input = br#"address_to_nonce_set""#.to_vec();
            input.push(byte);
            input.extend(b":[]");
            let tag = match f.read_member(&input, 0, 2, &mut scratch) {
                Err(DuplicateField) => 'D',
                Err(ExpectedColon) => 'E',
                Err(Value(ArrayError::ExpectedOpen)) => 'V',
                Ok(Some(25)) => 'S',
                other => panic!("{other:?}"),
            };
            print!("{tag}");
        }
        println!();
    }
}
