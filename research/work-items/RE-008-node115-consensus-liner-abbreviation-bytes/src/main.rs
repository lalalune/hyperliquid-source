// MIT. Independently authored clean-room reconstruction of the #115 consensus
// liner abbreviation body at 0x4ec7ff0..0x4ec8167 (node/src/consensus/liner.rs:269).
// Semantics come from the RE-001 consensus-liner-abbreviation packet; this file
// only adds a compiled-byte comparison. The allocator matches the jemalloc
// sdallocx(ptr, size, 0) release observed at 0x4ec8125 and 0x4ec8157.
#![forbid(unsafe_code)]

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Long `0x`-prefixed strings keep the first six bytes (rounded down to a
/// character boundary) and the last four (rounded up), joined by two dots.
#[inline(never)]
pub fn abbreviate(s: String) -> String {
    if s.len() > 20 && s.starts_with("0x") {
        let a = s.floor_char_boundary(6);
        let mut b = s.len() - 4;
        while !s.is_char_boundary(b) {
            b += 1;
        }
        format!("{}..{}", &s[..a], &s[b..])
    } else {
        s
    }
}

fn main() {
    // Keep the out-of-line Rust ABI (sret return in RAX) by taking the address.
    let f = std::hint::black_box(abbreviate as fn(String) -> String);
    for x in std::env::args() {
        println!("{}", f(x));
    }
}

#[cfg(test)]
mod tests {
    use super::abbreviate;

    fn ab(s: &str) -> String {
        abbreviate(s.to_string())
    }

    #[test]
    fn threshold_and_prefix() {
        let twenty = "0x012345678901234567";
        assert_eq!(twenty.len(), 20);
        assert_eq!(ab(twenty), twenty);
        assert_eq!(ab("0x0123456789012345678"), "0x0123..5678");
        assert_eq!(ab("0X0123456789012345678"), "0X0123456789012345678");
        assert_eq!(ab("1x0123456789012345678"), "1x0123456789012345678");
        assert_eq!(ab("0xzzzzzzzzzzzzzzzzzzz"), "0xzzzz..zzzz");
    }

    #[test]
    fn character_boundaries() {
        // é is two bytes: byte 6 is a continuation byte, so the prefix stops at 5.
        assert_eq!(ab("0xabcé0123456789abcdef"), "0xabc..cdef");
        // A three-byte character straddling n-4 moves the suffix start forward.
        assert_eq!(ab("0x0123456789abcdefg€zz"), "0x0123..zz");
        assert_eq!(ab("0x0123456789abcdefgh€z"), "0x0123..€z");
        assert_eq!(ab("0x0123456789abcdefg€"), "0x0123..g€");
        assert_eq!(ab("0x0123456789abcd€"), "0x0123456789abcd€");
    }
}
