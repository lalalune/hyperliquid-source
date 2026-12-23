use node115_funding_read_reset::{CollectedPremium as P, FoldError};

#[test]
fn skip_before_bounds_and_preserve_duplicate_calls() {
    let mut count = 0;
    let rows = P::fold(
        vec![],
        &[9999, 10000, 10000, 0],
        &[9999, 0].into(),
        &[15],
        &[u64::MAX],
        |key, book, oracle| {
            assert_eq!((key, *book, oracle), (10000, 15, u64::MAX));
            count += 1;
            Ok::<_, ()>((count == 2).then_some(-0.0))
        },
    )
    .unwrap();
    assert_eq!(
        rows,
        [
            P {
                key: 10000,
                tag: 1,
                word: u64::MAX
            },
            P {
                key: 10000,
                tag: 0,
                word: 1 << 63
            }
        ]
    );
}

#[test]
fn first_fault_stops_projection() {
    let mut calls = vec![];
    let result = P::fold(
        vec![],
        &[0, 1, 2],
        &Default::default(),
        &[(), ()],
        &[77, 88],
        |key, _, _| {
            calls.push(key);
            if key == 1 { Err(1) } else { Ok(None) }
        },
    );
    assert_eq!(calls, [0, 1]);
    assert_eq!(result, Err(FoldError::Premium(1)));
}
