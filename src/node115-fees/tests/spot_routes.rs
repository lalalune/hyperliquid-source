use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::{
    spot_routes::SpotRoutes,
    vlm::{SpotQuote, VolumeMap},
};

fn put(r: &mut [u8], at: usize, v: u64) {
    r[at..at + 8].copy_from_slice(&v.to_le_bytes())
}

#[test]
fn routes() {
    let mut tokens = [[0; 344]; 4];
    let mut pairs = [[0; 32]; 5];
    for (r, v) in pairs.iter_mut().zip([3, 2, 0, 0, 3]) {
        put(r, 8, v)
    }
    let mut one = [[0; 24]];
    let mut two = [[0; 24]];
    let mut rec = [[0; 120]];
    put(&mut one[0], 8, 1);
    put(&mut one[0], 16, 9);
    put(&mut two[0], 8, 9);
    put(&mut two[0], 16, 17);

    for mode in 0..8 {
        put(&mut rec[0], 112, if mode == 6 { 18 } else { 17 });
        put(&mut rec[0], 48, if mode == 1 { 9 } else { 10 });
        let first: &[u64] = match mode {
            2 => &[],
            3 => &[1, 3, 2],
            4 => &[0, 1],
            _ => &[1, 0],
        };
        let second: &[u64] = if mode == 5 { &[4] } else { &[4, 2, 3] };
        for d in [0, 1, 2, 9, 19] {
            tokens[2][73] = d;
            let routes = SpotRoutes {
                first: if mode == 0 { &[] } else { &one },
                second: &two,
                records: &rec,
                metadata: &tokens,
                pairs: &pairs,
                lists: &[&[], first, second, &[]],
            };
            let max = u64::MAX;
            for (a, b) in [
                (0, 55),
                (55, 0),
                (101, 201),
                (max, 2),
                (max - 5, 9),
                (9, max - 5),
                (max, 11),
                (max, max),
                (4_500_000_001, 5_000_000_003),
                (5_000_000_003, 4_500_000_001),
            ] {
                let key = if mode == 7 { 0 } else { 1 };
                let mut trace = 0;
                let read = |p| match p {
                    2 => a,
                    1 => b,
                    3 => 37,
                    _ => panic!(),
                };
                let price = routes.price(key, |p| {
                    trace = trace * 10 + p;
                    read(p)
                });
                let v = match routes.value(key, 199, read) {
                    SpotQuote::Missing => -2,
                    SpotQuote::Converted(v) => v.map_or(-1, i128::from),
                };
                println!("R {mode} {d} {a} {b} {trace} {price} {v}");
            }
        }
    }
}

#[test]
fn through_balance_fold() {
    let mut pairs = [[0; 32]; 2];
    put(&mut pairs[0], 8, 2);
    let mut tokens = [[0; 344]; 3];
    tokens[2][73] = 1;
    let routes = SpotRoutes {
        first: &[],
        second: &[],
        records: &[],
        metadata: &tokens,
        pairs: &pairs,
        lists: &[&[], &[0], &[1]],
    };
    let mut header = [0; 72];
    header[16] = 1;
    let mut rows = [[0; 112]];
    put(&mut rows[0], 0, 1 << 63);
    put(&mut rows[0], 8, 1);
    put(&mut rows[0], 24, 2);
    let map = VolumeMap {
        header: &header,
        rows: &rows,
        index_storage: &[],
    };
    let sum = map.spot_base(
        &[0; 20],
        |_| panic!(),
        |_, _| &[(0, 299), (1, 199)],
        |k, v| routes.value(k, v, |p| if p == 1 { 101 } else { 201 }),
        |_| panic!(),
        &mut RecordingOverflowSink::default(),
    );
    assert_eq!(sum, 2 + 4039);
}

#[test]
fn bounds_follow_the_scan() {
    let mut pairs = [[0; 32]; 2];
    put(&mut pairs[1], 8, 2);
    let mut tokens = [[0; 344]; 3];
    tokens[2][72] = 1;
    let routes = SpotRoutes {
        first: &[],
        second: &[],
        records: &[],
        metadata: &tokens,
        pairs: &pairs,
        lists: &[&[], &[0, 99], &[0]],
    };
    assert_eq!(routes.price(1, |_| 31), 31);
    assert!(std::panic::catch_unwind(|| routes.price(3, |_| 0)).is_err());
    let bad = SpotRoutes {
        lists: &[&[], &[99, 0], &[]],
        ..routes
    };
    assert!(std::panic::catch_unwind(|| bad.price(1, |_| 0)).is_err());
    let bridge = SpotRoutes {
        lists: &[&[], &[1], &[0]],
        ..bad
    };
    let reads = std::cell::Cell::new(0);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| bridge.price(1, |_| {
            reads.set(reads.get() + 1);
            0
        })))
        .is_err()
    );
    assert_eq!(reads.get(), 2);
}
