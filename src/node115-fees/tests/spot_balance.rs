use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::{
    spot_balance::SpotValuation,
    spot_exclusion::Exclusions,
    spot_index::SpotIndex,
    spot_members::{MemberBooks, PhysicalBooks},
    spot_routes::SpotRoutes,
    vlm::VolumeMap,
};
use std::cell::RefCell;

fn put(bytes: &mut [u8], at: usize, x: u64) {
    bytes[at..at + 8].copy_from_slice(&x.to_le_bytes());
}

#[test]
fn physical_account() {
    let mut header = [0; 72];
    header[16] = 1;
    let mut row = [0; 112];
    row[0] = 2;
    row[8] = 7;
    row[16] = 3;
    row[24] = 2;
    let map = VolumeMap {
        header: &header,
        rows: &[row],
        index_storage: &[],
    };
    let mut pairs = [[0; 32]; 2];
    pairs[0][0] = 2;
    pairs[1][0] = 3;
    let mut first = [[0; 24]];
    first[0][8] = 2;
    first[0][16] = 9;
    let mut groups = [[0; 160]];
    groups[0][24] = 2;
    groups[0][56] = 3;
    groups[0][152] = 9;
    let index = SpotIndex {
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    };
    let mut records = [[0; 288]; 2];
    let mut backing = [[0; 1520]; 4];
    for (i, key) in [-2i64, -95, -1, 99_999_964].into_iter().enumerate() {
        let at = 168 + 32 * (i % 2);
        let record = &mut records[i / 2];
        put(record, at, if i % 2 == 0 { 2 } else { 1 << 63 });
        put(record, at + 8, i as u64 + 1);
        put(record, at + 16, if i % 2 == 0 { 3 } else { 0 });
        put(record, at + 24, 1);
        backing[i][0x5e2] = 1;
        put(
            &mut backing[i],
            if i % 2 == 0 { 136 } else { 0x588 },
            key as u64,
        );
    }
    put(&mut records[0], 264, 77);
    put(&mut records[1], 264, 99_999_947);
    let mut root = [0; 100];
    root[8] = 2;
    root[98] = 1;
    for mode in 0..3 {
        for length in [3, 4, 5, 0x100000004u64] {
            for hype in [false, true] {
                for amount in [0, 199, 20_000_000_000_000_000, u64::MAX] {
                    let mut metadata = [[0; 344]; 4];
                    put(&mut metadata[2], 56, 8);
                    put(&mut metadata[2], 64, length);
                    let routes = SpotRoutes {
                        first: &first,
                        second: &[],
                        records: &[],
                        metadata: &metadata,
                        pairs: &pairs,
                        lists: &[&[], &[], &[0], if mode == 2 { &[1, 1] } else { &[1] }],
                    };
                    let reads = RefCell::new(Vec::new());
                    let books = PhysicalBooks {
                        records: &records,
                        resolve: &|p| {
                            reads.borrow_mut().push(p);
                            match p {
                                1..=4 => Some(&backing[p as usize - 1]),
                                8 => Some(if hype { b"HYPE!" } else { b"HYPx!" }),
                                _ => panic!(),
                            }
                        },
                    };
                    let reader = MemberBooks {
                        books: &books,
                        exclusions: Exclusions {
                            root: u64::from(mode == 1),
                            height: 0,
                            resolve: &|_| Some(&root),
                        },
                        groups: &groups,
                        index,
                    };
                    let pricing = SpotValuation {
                        routes: &routes,
                        indices: &[index; 3],
                        reader: &reader,
                    };
                    let mut ring = [[0; 32]; 2];
                    put(&mut ring[1], 8, 299);
                    put(&mut ring[0], 0, 2);
                    put(&mut ring[0], 8, amount);
                    let total = pricing.account_base(
                        &map,
                        &[0; 20],
                        |p| {
                            assert_eq!(p, 7);
                            &ring
                        },
                        |_, _| panic!(),
                        &mut RecordingOverflowSink::default(),
                    );
                    let mut want = if mode == 0 {
                        vec![1, 2, 3, 4]
                    } else {
                        vec![1, 2]
                    };
                    if length == 4 {
                        want.push(8);
                    }
                    assert_eq!(*reads.borrow(), want);
                    if amount == 199 {
                        assert_eq!(total, if mode == 0 { 131 } else { 155 });
                    }
                    println!(
                        "B {mode} {length} {} {amount} {total} {}",
                        hype as u8,
                        reads.borrow().len()
                    );
                }
            }
        }
    }
}

#[test]
fn selected_book_errors_keep_their_address() {
    use node115_fees::{
        spot_levels::LevelError,
        spot_members::{BookSource, ReadError},
    };
    let mut record = [0; 288];
    put(&mut record, 168, 1);
    put(&mut record, 176, 4242);
    put(&mut record, 192, 1);
    let books = PhysicalBooks {
        records: &[record],
        resolve: &|_| None,
    };
    assert_eq!(books.load(1).err(), Some(ReadError::MissingBook(1)));
    assert_eq!(
        books.load(0).err(),
        Some(ReadError::Level(LevelError::MissingBytes(4242)))
    );
}
