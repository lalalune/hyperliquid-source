#[path = "../ordering.rs"]
mod ordering;
use ordering::{ordered, Order};

fn baseline() -> Order<'static> {
    Order {
        columns: [&[2., 2., 1.]; 6],
        volumes: &[0, 1 << 63, u64::MAX],
        levels: &[0., 1.],
        rates: &[1., 1., 0.],
        pairs: &[[1., 1.], [2., 2.]],
    }
}

#[test]
fn each_column_and_final_helper_reject_a_late_rise() {
    let mut s = baseline();
    assert!(ordered(&s));
    for column in &mut s.columns {
        *column = &[-0., 0.];
    }
    assert!(ordered(&s));
    const RISE: [f64; 3] = [1., 0., f64::from_bits(1)];
    for i in 0..6 {
        s.columns[i] = &RISE;
        assert!(!ordered(&s), "column {i}");
        s.columns[i] = &[1.];
    }
    assert!(ordered(&s));
    s.rates = &[1., 0., 1.];
    assert!(!ordered(&s));
}

#[test]
fn strict_thresholds_and_pair_exits() {
    let mut s = baseline();
    s.volumes = &[0, 1, 1];
    assert!(!ordered(&s));
    s = baseline();
    s.levels = &[0., -0.];
    assert!(!ordered(&s));
    // Local UCOMISD/JB admits unordered, whereas the pair loop needs JA.
    s.levels = &[0., f64::NAN];
    assert!(ordered(&s));
    s = baseline();
    for pair in [[1., 2.], [2., 1.], [f64::NAN, 2.], [2., f64::NAN]] {
        let rows = [[1., 1.], pair];
        assert!(!ordered(&Order { pairs: &rows, ..s }));
    }
    s.pairs = &[[0., 1.]];
    assert!(!ordered(&s));
    s.pairs = &[];
    assert!(ordered(&s));
}

#[test]
fn width_two_agrees_with_existing_scan() {
    let domain = [
        f64::NEG_INFINITY,
        -0.,
        0.,
        f64::from_bits(1),
        1.,
        f64::INFINITY,
        f64::NAN,
    ];
    for x in domain {
        for y in domain {
            let rise = node115_fee_window_scan::scan(&[x.to_bits(), y.to_bits()], 2)
                .unwrap()
                .found;
            let row = [x, y];
            let mut s = baseline();
            s.rates = &row;
            assert_eq!(ordered(&s), !rise);
            s.rates = &[];
            for i in 0..6 {
                s.columns[i] = &row;
                assert_eq!(ordered(&s), !rise);
                s.columns[i] = &[];
            }
        }
    }
}
