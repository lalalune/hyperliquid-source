// Independent synthetic layout probe. Never interpret opaque bytes as pointers.
use std::io::{self, Write};

#[repr(C)]
struct Role {
    state: u64,
    untouched: [u8; 8],
    label: [u64; 3],
    reserved: [u8; 256],
    nanos: u32,
    opaque: [u8; 4],
    context: [u8; 40],
    write: [u8; 680],
    read: [u8; 680],
    cache: [u8; 72],
    enabled: u8,
    tail: [u8; 7],
}

#[repr(C)]
struct Owner {
    counts: [u64; 2],
    role: Role,
    second: [u8; 1744],
    third: [u8; 1728],
}

fn fixture<const N: usize>(start: usize, shift: usize) -> [u8; N] {
    std::array::from_fn(|i| ((start + i) >> shift) as u8)
}

fn construct(flag: u8, shift: usize) -> Owner {
    Owner {
        counts: [2, 1],
        role: Role {
            state: 0,
            untouched: [0xcc; 8],
            label: [28, 0x12345678, 28],
            reserved: [0xcc; 256],
            nanos: 1_000_000_000,
            opaque: fixture(0x10, shift),
            context: fixture(0x108, shift),
            write: fixture(0x400, shift),
            read: fixture(0x158, shift),
            cache: fixture(0xc0, shift),
            enabled: u8::from(flag != 0),
            tail: [0xcc; 7],
        },
        second: fixture(0x2000, shift),
        third: fixture(0x3000, shift),
    }
}

fn main() {
    assert_eq!(size_of::<Owner>(), 0x1498);
    for shift in [0, 8] {
        for flag in 0..=255 {
            let value = construct(flag, shift);
            // repr(C), all fields initialized, field lengths sum to 0x1498.
            let bytes = unsafe {
                std::slice::from_raw_parts((&value as *const Owner).cast::<u8>(), size_of::<Owner>())
            };
            io::stdout().write_all(bytes).unwrap();
        }
    }
}
