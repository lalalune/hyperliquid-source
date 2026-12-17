fn main() {
    let bytes: Vec<_> = (0u8..32).collect();
    let mut pre = vec![0xd9, 0x42, b'0', b'x'];
    for b in bytes {
        pre.extend(format!("{b:02x}").as_bytes())
    }
    let raw = blake3::hash(&pre);
    println!("raw {raw}");
    let state = b"\x81\xa6height\xcd\x27\x10";
    let mut hasher = blake3::Hasher::new();
    hasher
        .update(blake3::hash(state).as_bytes())
        .update(raw.as_bytes());
    println!("linked {}", hasher.finalize());
}
