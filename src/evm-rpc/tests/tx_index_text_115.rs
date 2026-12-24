//! The transaction index of `eth_getTransactionByBlock{Number,Hash}AndIndex` is
//! read as node #115's `Index` decoder `0x26e6440` reads it. The vectors are
//! that decoder's own answers, from `verify.py` of the packet below.

use evm_rpc::JsonVal;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-i3922-tx-index-text-115/vectors.tsv"
);

fn text(hex: &str) -> String {
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn index_text_is_read_as_115_reads_it() {
    let (mut accepted, mut refused) = (0, 0);
    for line in VECTORS.lines() {
        let (hex, answer) = line.split_once('\t').unwrap();
        let text = text(hex);
        let want = answer.parse::<u64>().ok();
        assert_eq!(want.is_none(), answer == "error");
        assert_eq!(JsonVal::Str(text.clone()).as_u64_strict(), want, "{text:?}");
        if want.is_some() {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (165, 1677));
}
