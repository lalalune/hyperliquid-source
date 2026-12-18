// SPDX-License-Identifier: MIT
#[unsafe(no_mangle)]
pub fn states(bytes: &[u8]) -> Result<SeqMap<User, FeeUserState>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}

#[test]
fn layout_and_hint() {
    type Pair = (User, FeeUserState);
    assert_eq!(size_of::<Pair>(), 248);
    for (hint, rows) in [
        (None, 0),
        (Some(4227), 4227),
        (Some(4228), 4228),
        (Some(4229), 4228),
    ] {
        assert_eq!(cautious::<Pair>(hint), rows);
    }
}

#[cfg(test)]
fn wire(keys: &[u8]) -> Vec<u8> {
    let mut buf = vec![0x90 | keys.len() as u8];
    for key in keys {
        buf.extend_from_slice(&[0x92, 0xd9, 40]);
        buf.extend([*key; 40]);
        buf.push(0x80);
    }
    buf
}

#[test]
fn order_and_duplicates() {
    assert!(states(&[0x90]).unwrap().0.is_empty());
    let map = states(&wire(b"721")).unwrap().0;
    let order = map.keys().map(|u| u.0 .0 .0[0]).collect::<Vec<_>>();
    assert_eq!(order, [0x77, 0x22, 0x11]);
    for keys in [&b"77"[..], b"727"] {
        let error = states(&wire(keys)).err().unwrap().to_string();
        assert_eq!(error, "duplicate key");
    }
    let mut truncated = wire(b"72");
    truncated.pop();
    assert!(states(&truncated).is_err());
}

#[unsafe(no_mangle)]
pub fn from_json(text: &str) -> Result<SeqMap<User, FeeUserState>, serde_json::Error> {
    serde_json::from_str(text)
}

#[test]
fn json_rows() {
    let a = "1".repeat(40);
    let b = "2".repeat(40);
    let text = format!(r#"[["{a}",{{}}],["{b}",{{}}]]"#);
    assert_eq!(from_json(&text).unwrap().0.len(), 2);
    let duplicate = from_json(&text.replace(&b, &a)).err().unwrap();
    assert!(duplicate.to_string().contains("duplicate key"));
    assert!(from_json(&text[..text.len() - 1]).is_err());
}
