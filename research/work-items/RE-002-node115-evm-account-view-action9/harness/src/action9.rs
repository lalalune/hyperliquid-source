//! CoreWriter action 9 admission (0x38bee80 of node #115).

/// The low byte of an ABI word whose other bytes are zero.
#[inline(always)]
fn small_word(word: &[u8]) -> Option<u8> {
    word[..31].iter().all(|&v| v == 0).then_some(word[31])
}

#[inline(always)]
fn address(word: &[u8]) -> Option<[u8; 20]> {
    word[..12].iter().all(|&v| v == 0).then(|| word[12..32].try_into().unwrap())
}

/// Head of the arguments (address, string): a padded address, the offset 64 and a string length below 256.
#[unsafe(no_mangle)]
pub fn action9_admits(payload: &[u8]) -> bool {
    let Some(p) = payload.get(..96) else { return false };
    let who = address(&p[..32]);
    let Some(offset) = small_word(&p[32..64]) else { return false };
    let length = small_word(&p[64..96]);
    if who.is_none() || offset != 64 {
        return false;
    }
    length.is_some()
}

#[test]
fn boundaries() {
    let mut p = [0u8; 97];
    p[63] = 64;
    for n in 0..=97 {
        assert_eq!(action9_admits(&p[..n]), n >= 96);
    }
    for i in 0..97 {
        let saved = p[i];
        for b in 0..=255 {
            p[i] = b;
            let valid = match i {
                12..=31 | 95.. => true,
                63 => b == 64,
                _ => b == 0,
            };
            assert_eq!(action9_admits(&p), valid, "byte {i} = {b}");
        }
        p[i] = saved;
    }
}
