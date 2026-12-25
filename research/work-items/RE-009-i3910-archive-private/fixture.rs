//! Tests use a one-field serializer and a database recorder to expose decisions in store.
//! The static object comparison never links these fixtures.
use super::*;
use serde::ser::{Error, SerializeStruct};
use std::{
    cell::{Cell, RefCell},
    marker::PhantomData,
    sync::Arc,
};

thread_local! {
    static EVENTS:RefCell<Vec<(u64,u64)>>=const{RefCell::new(Vec::new())};
    static RELEASES:RefCell<Vec<usize>>=const{RefCell::new(Vec::new())};
    static ENCODE:Cell<u8>=const{Cell::new(0)};
}

pub(super) fn record_drop(n: usize) {
    RELEASES.with_borrow_mut(|r| r.push(n));
}
pub(super) fn record_send(t: &DateTime<Utc>, n: u64, number: u64) {
    assert_eq!(t, &DateTime::<Utc>::UNIX_EPOCH);
    EVENTS.with_borrow_mut(|e| e.push((n, number)));
}

pub(super) fn serialize_number<S: serde::Serializer>(n: u64, s: S) -> Result<S::Ok, S::Error> {
    let mut out = s.serialize_struct("projection", 1)?;
    out.serialize_field("number", &n)?;
    match ENCODE.get() {
        1 => Err(S::Error::custom("fixture")),
        2 => panic!("fixture"),
        _ => out.end(),
    }
}

fn row(number: u64) -> BlockAndReceipts {
    BlockAndReceipts {
        before: [0; 68],
        number,
        metadata: [0; 27],
        state: 0.into(),
        hash_kind: 0,
        hash: Cell::new([0; 32]),
        gap: [0; 7],
        transactions: vec![Owned([0; 336])],
        body_tail: [0; 6],
        receipts: vec![Owned([0; 40])],
        system_txs: vec![Owned([0; 288])],
        calls: std::collections::VecDeque::from([Owned([0; 56])]),
        highest: None,
    }
}
fn reset() {
    ENCODE.set(0);
    EVENTS.with_borrow_mut(Vec::clear);
    RELEASES.with_borrow_mut(Vec::clear);
    rocksdb::CREATED.set(0);
    rocksdb::RELEASED.set(0);
    rocksdb::PUTS.set(0);
}
fn archive(mode: Mode, state: Option<Rows<u64>>) -> Archive {
    reset();
    Archive {
        rows: state.map(|s| BTreeMap::from([((), s)])),
        table: Table {
            prefix: b"Eb".to_vec(),
            db: Arc::default(),
            mode,
            _keys: PhantomData,
        },
        sink: Sink {
            capacity: 0,
            state: [0; 21],
        },
    }
}
fn key(n: u64) -> Vec<u8> {
    [b"Eb".as_slice(), &n.to_be_bytes()].concat()
}
fn batch(a: &Archive) -> Vec<Vec<rocksdb::Pair>> {
    a.table.db.writes.lock().unwrap().clone()
}
fn released(puts: usize) {
    assert_eq!(
        (
            rocksdb::CREATED.get(),
            rocksdb::PUTS.get(),
            rocksdb::RELEASED.get()
        ),
        (1, puts, 1)
    );
    RELEASES.with_borrow(|v| assert_eq!(v.as_slice(), [336, 40, 288, 56]));
}
fn check_number(a: &Archive, n: u64) {
    assert_eq!(
        a.sink.capacity >= 0,
        EVENTS.with_borrow(|e| e.as_slice() == [(n, n)])
    );
    let w = batch(a);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].len(), 1);
    assert_eq!(w[0][0].0, key(n));
}
#[test]
fn height_big_endian_and_named() {
    for n in [
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        0x0102030405060708,
        u64::MAX,
    ] {
        let mut a = archive(Mode::EvmBlocks, None);
        store(&mut a, row(n));
        check_number(&a, n);
        let v = &batch(&a)[0][0].1;
        assert_eq!(&v[..8], b"\x81\xa6number");
        assert_eq!(rmp_serde::from_slice::<u64>(&v[8..]).unwrap(), n);
        released(1);
    }
}
#[test]
fn kind_masks_all_29() {
    use Mode::*;
    for (k, mode) in [
        Candle,
        FundingLedgerUpdates,
        NonFundingLedgerUpdates,
        BoleInterest,
        PortfolioSamples,
        UserFills,
        AssetTrades,
        LegacyRewardHistory,
        ExplorerUserTxs,
        FundingHistory,
        AssetCtxHistory,
        OrderHistory,
        UserTwapSliceFills,
        TwapHistory,
        UserPositionSamples,
        UserAggregatedFills,
        SpotEvents,
        GovProposals,
        DelegatorEvents,
        DelegatorRewardHistory,
        ValidatorBucketStats,
        EvmTxs,
        EvmBlockNumbers,
        EvmBlocks,
        SettledOutcomes,
        SettledQuestions,
        EvmStateAccounts,
        EvmStateContracts,
        EvmStateStorage,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(mode as usize, k);
        let flag = 1u32 << k;
        let mut a = archive(mode, None);
        store(&mut a, row(42));
        check_number(&a, 42);
        let v = &batch(&a)[0][0].1;
        if flag & 0x1c800000 != 0 {
            assert_eq!(v, b"\x81\xa6number*")
        } else {
            assert_eq!(v, b"\x91*")
        }
        released(1);
        let mut a = archive(mode, Some(Rows::Empty));
        store(&mut a, row(42));
        let state = &a.rows.as_ref().unwrap()[&()];
        if flag & 0x1fffe5 != 0 {
            assert!(matches!(
                state,
                Rows::Span {
                    first: 42,
                    last: 42,
                    rows: 1
                }
            ));
            check_number(&a, 42);
        } else if flag & 0x1fe00000 != 0 {
            assert!(matches!(state, Rows::Empty));
            assert!(batch(&a).is_empty());
        } else {
            assert!(matches!(state, Rows::First(42)));
            check_number(&a, 42);
        }
        released(1);
    }
}
#[test]
fn stale_equal_advance_and_saturation() {
    for (n, count, expected_last, expected_count) in [
        (6, 4, 7, 4),
        (7, 4, 7, 4),
        (8, 4, 8, 5),
        (8, u64::MAX, 8, u64::MAX),
        (7, u64::MAX, 7, u64::MAX),
    ] {
        let mut a = archive(
            Mode::EvmBlocks,
            Some(Rows::Span {
                first: 1,
                last: 7,
                rows: count,
            }),
        );
        store(&mut a, row(n));
        if n < 7 {
            assert_eq!(batch(&a), vec![vec![]]);
            assert!(EVENTS.with_borrow(Vec::is_empty));
            released(0);
        } else {
            check_number(&a, n);
            released(1);
        }
        assert!(
            matches!(a.rows.as_ref().unwrap()[&()],Rows::Span{first:1,last,rows} if last==expected_last&&rows==expected_count)
        );
    }
}
#[test]
fn first_only_negative_sink_and_submit_error() {
    for word in [isize::MIN, -1, 0, isize::MAX] {
        let mut a = archive(Mode::EvmBlocks, Some(Rows::First(8)));
        a.sink.capacity = word;
        Arc::get_mut(&mut a.table.db).unwrap().fail = true;
        store(&mut a, row(2));
        check_number(&a, 2);
        assert_eq!(EVENTS.with_borrow(Vec::len), usize::from(word >= 0));
        assert!(matches!(a.rows.as_ref().unwrap()[&()], Rows::First(8)));
        released(1);
    }
}
#[test]
fn partial_writer_failure_discards_bytes() {
    let mut a = archive(Mode::EvmBlocks, None);
    ENCODE.set(1);
    store(&mut a, row(19));
    check_number(&a, 19);
    assert!(batch(&a)[0][0].1.is_empty());
    released(1);
}
#[test]
fn panic_releases_batch_and_owned_row() {
    let mut a = archive(Mode::EvmBlocks, None);
    ENCODE.set(2);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store(&mut a, row(11)))).is_err()
    );
    assert!(batch(&a).is_empty());
    released(0);
}
#[test]
fn tracker_miss_seeks_zero() {
    let mut a = archive(Mode::Candle, None);
    a.rows = Some(BTreeMap::new());
    Arc::get_mut(&mut a.table.db).unwrap().keys = vec![key(5), key(7), b"Ec".to_vec()];
    store(&mut a, row(8));
    assert_eq!(*a.table.db.seek_keys.lock().unwrap(), vec![key(0)]);
    assert!(matches!(
        a.rows.as_ref().unwrap()[&()],
        Rows::Span {
            first: 5,
            last: 8,
            rows: 3
        }
    ));
    check_number(&a, 8);
    released(1);
}
