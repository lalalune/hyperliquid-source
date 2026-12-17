#[path = "../address.rs"]
mod address;
use address::{AddressError::*, parse_cid_address};
use node115_shortstring_intern::{KeyCache, Path, RowError, build_rows};

#[test]
fn split_precedes_padding_and_padding_precedes_decode() {
    assert_eq!(
        parse_cid_address(&format!("0x{}", "z".repeat(39))),
        Err(TooShort)
    );
    for ch in ['é', '水', '🦀'] {
        for cut in 1..ch.len_utf8() {
            let text = format!("0x1{ch}{}", "z".repeat(40 - ch.len_utf8() + cut));
            assert_eq!(parse_cid_address(&text), Err(SplitCodePoint));
        }
        assert_eq!(
            parse_cid_address(&format!("{ch}{}", "z".repeat(40))),
            Err(NonzeroPadding)
        );
    }
    assert_eq!(
        parse_cid_address(&format!("0x000{}", "aF".repeat(20))),
        Ok([0xaf; 20])
    );
}

#[test]
fn nested_prefix_rebases_offset_and_skipped_bytes_still_count() {
    let prefix = "0x0000x";
    assert_eq!(
        parse_cid_address(&format!("{prefix}{}", "a".repeat(38))),
        Err(InvalidHexLength)
    );
    let text = format!("{prefix}F\t \r\n水{}", "0".repeat(30));
    assert_eq!(
        parse_cid_address(&text),
        Err(InvalidHex {
            character: '水',
            offset: 5
        })
    );
    for ch in [' ', '\t', '\r', '\n'] {
        assert_eq!(
            parse_cid_address(&format!("{ch}{}", "0".repeat(39))),
            Err(InvalidHexLength)
        );
    }
}

#[test]
fn invalid_second_address_retains_its_interned_key_and_stops_iteration() {
    let mut cache = KeyCache::new();
    let bad = "abcdefghijklmnopq";
    let next = "abcdefghijklmnopqr";
    let good = "AB".repeat(20);
    let invalid = format!("{}!", "0".repeat(39));
    let rows = build_rows(
        &mut cache,
        [("a", good.as_str()), (bad, &invalid), (next, &good)],
        parse_cid_address,
    );
    assert_eq!(
        rows,
        Err(RowError {
            index: 1,
            source: InvalidHex {
                character: '!',
                offset: 39
            }
        })
    );
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.key_for(bad).path, Path::Hit);
    assert_eq!(cache.key_for(next).path, Path::MissInserted);
}
