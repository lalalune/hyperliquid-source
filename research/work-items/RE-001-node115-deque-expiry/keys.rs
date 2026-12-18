pub fn append(keys: &mut Vec<[u8; 32]>, key: [u8; 32]) {
    keys.push(key);
}

pub fn release(buffer: std::sync::Arc<Vec<u8>>) {
    drop(buffer);
}
