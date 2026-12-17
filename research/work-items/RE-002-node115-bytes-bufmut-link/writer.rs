#[no_mangle]
pub fn writer(bytes: &mut Vec<u8>) -> &mut dyn bytes::BufMut {
    bytes
}

#[cfg(mixed)]
#[no_mangle]
pub fn reserve_words(words: &mut Vec<u64>, additional: usize) {
    words.reserve(additional)
}
