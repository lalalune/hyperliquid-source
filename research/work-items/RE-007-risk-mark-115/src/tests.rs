//! Exercises the reconstructed caller using synthetic three-word premium returns.
use super::*;
use std::mem::size_of;
use std::panic::catch_unwind;
use std::sync::LazyLock;

static CTX: LazyLock<Ctx> = LazyLock::new(|| Ctx {
    w: [0; 45],
    on: true,
});
const PARAMS: Params = Params { k: 17 };

fn book(tag: u64, bits: u64) -> Book {
    let mut w = [0; 36];
    w[0] = tag;
    w[1] = bits;
    Book { w }
}

fn row(px: u64) -> OraclePx {
    OraclePx { px, rest: [0; 11] }
}

#[test]
fn reject_bad_rows_after_skip_in_book_then_oracle_order() {
    let empty = Books(Vec::new());
    let short = Oracle(Vec::new());
    let books = Books(vec![book(7, 123)]);
    let oracle = Oracle(vec![row(1)]);
    let skip = BTreeSet::from([u64::MAX]);
    assert!(marks(vec![u64::MAX], &skip, &empty, &CTX, &short, &PARAMS).is_empty());
    assert!(marks(Vec::new(), &skip, &empty, &CTX, &short, &PARAMS).is_empty());
    assert!(catch_unwind(|| pick(&skip, &empty, &CTX, &oracle, &PARAMS)(0)).is_err());
    assert!(catch_unwind(|| pick(&skip, &books, &CTX, &short, &PARAMS)(0)).is_err());
    assert!(catch_unwind(|| marks(vec![1], &skip, &books, &CTX, &oracle, &PARAMS)).is_err());
}

#[test]
fn full_id_membership_local_lookup_and_payload_bits() {
    assert_eq!(
        (
            size_of::<Book>(),
            size_of::<OraclePx>(),
            size_of::<Option<px::Quote>>(),
            size_of::<(u64, Mark)>()
        ),
        (288, 96, 24, 24)
    );
    let skip: BTreeSet<u64> = (0..240).collect();
    let nan = 0x7ff8_1234_5678_9abc;
    let books = Books(vec![book(u64::MAX, nan), book(0, 71)]);
    let oracle = Oracle(vec![row(4), row(u64::MAX)]);
    let f = pick(&skip, &books, &CTX, &oracle, &PARAMS);
    assert_eq!(size_of_val(&f), 40);
    assert!(f(1).is_none());
    assert!(matches!(f(10000), Some((10000, Mark::Computed(d))) if d.to_bits() == nan));
    assert!(matches!(f(10001), Some((10001, Mark::Oracle(u64::MAX)))));
    assert!(f(239).is_none());
}

#[test]
fn ordered_split_reduction_and_growth() {
    let mut books = Books((0..10000).map(|_| book(0, 0)).collect());
    let negative_zero = (-0.0_f64).to_bits();
    books.0[9999] = book(1, negative_zero);
    let oracle = Oracle((0..10000).map(|v| row(v + 10)).collect());
    let skip = BTreeSet::from([42, 10042, 0]);
    let ids = [0, 42, 10042, 9999, 10000, u64::MAX, 10000].repeat(128);
    for n in [1, 2] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap();
        let rows = pool.install(|| marks(ids.clone(), &skip, &books, &CTX, &oracle, &PARAMS));
        assert_eq!(rows.len(), 4 * 128);
        for chunk in rows.chunks_exact(4) {
            assert!(matches!(chunk[0], (9999, Mark::Computed(x)) if x.to_bits()==negative_zero));
            assert!(matches!(chunk[1], (10000, Mark::Oracle(10))));
            assert!(matches!(chunk[2], (u64::MAX, Mark::Oracle(1625))));
            assert!(matches!(chunk[3], (10000, Mark::Oracle(10))));
        }
    }
}
