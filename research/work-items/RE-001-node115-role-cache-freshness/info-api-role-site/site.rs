// Independent model of the role lock's registration key.
use std::sync::atomic::{AtomicU64, Ordering};

#[repr(C)]
pub struct Site {
    file: &'static str,
    line: u32,
    column: u32,
}

#[no_mangle]
pub static ROLE_SITE: Site = Site {
    file: "info_server/src/abci_state_info_handler.rs",
    line: 822,
    column: 24,
};

#[repr(C)]
#[derive(PartialEq, Eq)]
struct Key {
    file: &'static str,
    line: u32,
    serial: u64,
}

fn register(site: &'static Site, next: &AtomicU64) -> Key {
    Key {
        file: site.file,
        line: site.line,
        serial: next.fetch_add(1, Ordering::SeqCst),
    }
}

fn fold(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    (product ^ (product >> 64)) as u64
}

impl Key {
    // This specialization covers the 42-byte handler path only.
    fn probe(&self) -> u64 {
        let bytes = self.file.as_bytes();
        assert_eq!(bytes.len(), 42);
        let word = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        let lane = |seed, i| fold(seed ^ word(i), 0xa4093822299f31d0 ^ word(i + 8));
        let left = lane(0x243f6a8885a308d3, 0) ^ word(26);
        let right = lane(0x13198a2e03707344, 16) ^ word(34);
        const M: u64 = 0xf1357aea2e62a9c5;
        let path = fold(left, right) ^ bytes.len() as u64;
        self.serial
            .wrapping_mul(M)
            .wrapping_add(path)
            .wrapping_mul(0x1427bb2d3769b199)
            .wrapping_add(self.line.into())
            .wrapping_add(0x44456f4434471b3b)
            .wrapping_mul(M)
            .rotate_left(20)
    }
}

fn main() {
    for start in [0, 1, 1 << 32, 1 << 63, u64::MAX - 1, u64::MAX] {
        let next = AtomicU64::new(start);
        let key = register(&ROLE_SITE, &next);
        let hash = key.probe();
        println!(
            "{} {} {} {hash:016x} {}",
            key.line,
            key.serial,
            next.load(Ordering::Relaxed),
            hash >> 57
        );
    }
}
