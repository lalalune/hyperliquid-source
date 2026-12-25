// Native consumer test only. Use names from the checked-in generated declaration.
use peeking_take_while::PeekableExt;

fn main() {
    let text = include_str!("../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/bindings-x86_64-unknown-linux-gnu.rs");
    let (_, rest) = text.split_once("pub struct __va_list_tag {").unwrap();
    let names: Vec<_> = rest.split_once('}').unwrap().0.lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .map(|field| field.split_once(':').unwrap().0).collect();
    assert_eq!(names, ["gp_offset", "fp_offset", "overflow_arg_area", "reg_save_area"]);
    // Model a bitfield run at each possible boundary, including both ends.
    for split in 0..=names.len() {
        let mut input = names[..split].iter().copied().map(|n| (n, None))
            .chain([("flag", Some(1)), ("mode", Some(2))])
            .chain(names[split..].iter().copied().map(|n| (n, None))).fuse().peekable();
        let before: Vec<_> = input.peeking_take_while(|f| f.1.is_none()).map(|f| f.0).collect();
        assert_eq!(before, names[..split]);
        let bits: Vec<_> = input.peeking_take_while(|f| f.1.is_some()).collect();
        assert_eq!(bits, [("flag", Some(1)), ("mode", Some(2))]);
        let after: Vec<_> = input.peeking_take_while(|f| f.1.is_none()).map(|f| f.0).collect();
        assert_eq!(after, names[split..]);
        assert_eq!(input.next(), None);
    }
    let mut plain = names.iter().peekable();
    assert!(plain.peeking_take_while(|_| true).eq(names.iter()));
    assert_eq!(plain.next(), None);
    println!("plain=4 mixed_boundaries=5 lost_fields=0");
}
