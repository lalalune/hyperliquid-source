#![forbid(unsafe_code)]
use node115_archive_block::checked;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

include!("../../../src/node115-db/archive-block/stored.rs");

fn main() {
    let cases: &[(&[u8], &str, &str)] = &[
        (
            &[],
            "IO error while reading marker: failed to fill whole buffer",
            "",
        ),
        (&[0xc1], "wrong msgpack marker Reserved", "wQ=="),
        (
            &[0xc0],
            "invalid type: unit value, expected struct EvmArchiveBlock",
            "wA==",
        ),
        (
            &[0x90],
            "invalid length 0, expected struct EvmArchiveBlock with 5 elements",
            "kA==",
        ),
        (
            &[0x90, 0xff, 0xff, 0xff, 0xff],
            "invalid length 0, expected struct EvmArchiveBlock with 5 elements",
            "kP////8=",
        ),
        (&[0xc1, 0xff, 0xfe], "wrong msgpack marker Reserved", "wf/+"),
    ];
    for &(bytes, reason, encoded) in cases {
        let StoredDecodeError::Message(text) = decode_stored(black_box(bytes)).unwrap_err();
        assert_eq!(text, format!("{reason}: {encoded}"));
    }
    println!(
        "{} stored decode failures checked, including unread suffixes",
        cases.len()
    );
}
