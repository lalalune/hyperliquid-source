// Independent MessagePack votes for the small runtime test fixture.
fn main() {
    let state = b"\x81\xa6height\x2a";
    let root = std::array::from_fn::<u8, 32, _>(|i| i as u8);
    let mut linked = blake3::Hasher::new();
    linked.update(blake3::hash(state).as_bytes()).update(&root);
    let hash = linked.finalize();
    println!("l1 {hash}");
    for h in [0, 42, u64::MAX] {
        let mut buf = vec![0x92];
        if h == u64::MAX {
            buf.push(0xcf);
            buf.extend(h.to_be_bytes());
        } else {
            buf.push(h as u8);
        }
        buf.extend([0xd9, 0x42]);
        buf.extend(format!("0x{hash}").as_bytes());
        println!("{h} {}", blake3::hash(&buf));
    }
}
