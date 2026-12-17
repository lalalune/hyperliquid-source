use trie::{Char16TrieIterator, TrieResult};

#[no_mangle]
pub fn compose(it: &mut Char16TrieIterator<'_>, first: char, second: char) -> Option<char> {
    if it.next(second) == TrieResult::NoValue {
        if let TrieResult::FinalValue(value) = it.next(first) {
            return char::from_u32(value as u32);
        }
    }
    None
}
