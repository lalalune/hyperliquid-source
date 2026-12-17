// Linked to the independent BLAKE3 crate plus the locked MessagePack codec.
fn vote_oracle(height: u64, digest: [u8; 32]) -> [u8; 32] {
    let text = format!("0x{}", blake3::Hash::from_bytes(digest).to_hex());
    let raw = rmp_serde::to_vec(&(height, text)).unwrap();
    *blake3::hash(&raw).as_bytes()
}
