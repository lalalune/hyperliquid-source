unsafe fn account_entry(k: &Address, v: &Account) -> Vec<u8> {
    let address = k.to_vec();
    let mut bytes = [0; 72];
    for (chunk, limb) in bytes[..32].chunks_exact_mut(8).zip(v[..4].iter().rev()) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    bytes[32..40].copy_from_slice(&v[8].to_be_bytes());
    bytes[40..].copy_from_slice(v[4..8].as_bytes());
    [address, bytes.to_vec()].concat()
}
