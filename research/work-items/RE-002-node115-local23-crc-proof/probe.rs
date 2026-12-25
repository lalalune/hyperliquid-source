// Compile-time comparator only. No node code or binary input.
#![no_std]
use crc::{Crc, CRC_32_ISO_HDLC};

const IEEE: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);

#[repr(C)]
pub struct Values {
    table: [u32; 256],
    empty: u32,
    check: u32,
    header: u32,
}

#[used]
#[link_section = ".crc_probe"]
pub static VALUES: Values = Values {
    table: IEEE.table()[0],
    empty: IEEE.checksum(b""),
    check: IEEE.checksum(b"123456789"),
    header: IEEE.checksum(&[0x1f, 0x8b]),
};
