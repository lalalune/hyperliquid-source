use node115_risk_book_counter::{
    pair::{read_pair, BookEntry, PairReader},
    Book, Code, Ctx, Row, Slot, Token,
};
use std::mem::{offset_of, size_of};
use std::num::NonZeroU64;

fn entry(n: u64) -> BookEntry {
    BookEntry {
        prefix: [0; 33],
        value: NonZeroU64::new(n).unwrap(),
        suffix: [0; 2],
    }
}

#[test]
fn pair_conversion_and_bypass() {
    assert_eq!(size_of::<BookEntry>(), 0x120);
    assert_eq!(offset_of!(BookEntry, value), 0x108);
    assert_eq!(size_of::<Result<NonZeroU64, Code>>(), 16);
    let mut book = Book {
        ids: Default::default(),
        ids2: Default::default(),
        rows: Default::default(),
        assets: Default::default(),
    };
    book.ids.insert(7, 2);
    let mut rest = [0; 16];
    rest[3] = 7;
    rest[7] = 0;
    book.rows.insert(2, Row { wide: 0, rest });
    let ctx = Ctx {
        slots: (0..3)
            .map(|_| Slot {
                key: 7,
                rest: [0; 3],
            })
            .collect(),
        tokens: vec![Token {
            head: [0; 10],
            pxs: vec![42],
            tail: [0; 30],
        }],
    };
    let entries = vec![
        entry(100_000_000),
        entry(99_999_999),
        entry(100_000_001),
        entry(u64::MAX),
    ];
    let mut reader = PairReader {
        entries: &entries,
        native: &3,
        book: &book,
        ctx: &ctx,
    };
    let read = |r: &PairReader, p| read_pair(&p, r).map(|v| v.map(NonZeroU64::get));
    assert_eq!(read(&reader, [0, 1]), [Err(Code::Full), Ok(1)]);
    assert_eq!(read(&reader, [2, 0]), [Err(Code::TooBig), Err(Code::Full)]);
    // The native entry has no corresponding slot. Its raw value survives in either lane.
    assert_eq!(read(&reader, [3, 1]), [Ok(u64::MAX), Ok(1)]);
    assert_eq!(read(&reader, [2, 3]), [Err(Code::TooBig), Ok(u64::MAX)]);
    reader.native = &0;
    assert_eq!(read(&reader, [0, 0]), [Ok(100_000_000); 2]);
    // Even a bypassed second lane must index entries, after the first returned Err.
    reader.native = &4;
    assert!(std::panic::catch_unwind(|| read_pair(&[2, 4], &reader)).is_err());
}
