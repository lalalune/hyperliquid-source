#![forbid(unsafe_code)]

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub words: [u64; 2],
    pub bytes: Vec<u8>,
}

/// Independently authored safe model of the observed in-place collector.
#[inline(never)]
pub fn finish(iter: std::vec::IntoIter<Entry>) -> Vec<Entry> {
    iter.map(|entry| entry).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(word: u64, bytes: &[u8]) -> Entry {
        Entry { words: [word, !word], bytes: bytes.to_vec() }
    }

    #[test]
    fn empty_full_and_partial_iteration() {
        assert_eq!(finish(Vec::new().into_iter()), Vec::new());
        let full = vec![entry(1, &[1, 2]), entry(2, &[]), entry(3, &[3, 4, 5])];
        assert_eq!(finish(full.clone().into_iter()), full);

        let mut iter = full.clone().into_iter();
        assert_eq!(iter.next(), Some(entry(1, &[1, 2])));
        assert_eq!(finish(iter), full[1..]);
    }

    #[test]
    fn nonuniform_payloads_and_length_are_preserved() {
        let input = vec![
            entry(0, &[0; 31]),
            entry(u64::MAX, &[0xff; 257]),
            entry(17, b"rpc"),
        ];
        let output = finish(input.clone().into_iter());
        assert_eq!(output, input);
        assert_eq!(output.len(), 3);
        assert_eq!(output[1].bytes.len(), 257);
    }
}
