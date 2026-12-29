use super::*;

pub fn key(n: u32) -> Address {
    let mut addr = [0x80; 20];
    addr[16..].copy_from_slice(&n.to_be_bytes());
    addr
}

pub fn entry(next: Address) -> Entry {
    Entry {
        data: [u64::MAX; 20],
        next,
    }
}

pub fn exchange(links: Map) -> Exchange {
    Exchange {
        pad: [0; 323],
        links,
    }
}

pub fn check(ex: &Exchange, addr: Address, expected: Option<Address>) {
    let answer = resolve(ex, &addr);
    assert_eq!(answer.valid, expected.is_some());
    if let Some(value) = expected {
        // The true arm of resolve initializes all 20 bytes.
        assert_eq!(unsafe { answer.key.assume_init() }, value);
    }
}

pub fn both(pairs: &[(u32, u32)], from: u32, expected: Option<u32>) {
    let rows = || pairs.iter().map(|&(a, b)| (key(a), entry(key(b))));
    for links in [Map::Small(rows().collect()), Map::Tree(rows().collect())] {
        check(&exchange(links), key(from), expected.map(key));
    }
}
