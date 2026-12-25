use node115_risk_spot_balance_guards::{
    collector::Row,
    storage::{guarded, Storage},
};

#[test]
fn guard_sees_only_retained_amounts() {
    let mut record = [0; 20];
    record[3] = 41;
    for n in [1, 2, 20, 21, 64, 65, 127] {
        for error in [None, Some(0x18)] {
            let mut reports = Vec::new();
            let result = guarded(
                &[[0; 15]],
                &[record],
                0,
                0,
                |keys| {
                    assert_eq!(keys.tokens, [41; 2]);
                    let row = |i, amount| Row {
                        key: [i; 20],
                        opaque: [0; 4],
                        value: [999, amount],
                    };
                    let mut rows = vec![row(0, u64::MAX)];
                    rows.extend((0..n).rev().map(|i| row(i, 1)));
                    rows
                },
                |code| reports.push(code),
                |user, token, wei| {
                    assert_eq!((user[0], user[19], token, wei), (b'2', 41, 41, n as u64));
                    error.map_or(Ok(111), Err)
                },
            );
            assert!(reports.is_empty());
            match result {
                Err(code) => assert_eq!(Some(code), error),
                Ok(storage) => {
                    assert!(error.is_none());
                    assert_eq!(matches!(storage, Storage::Ring(_)), n <= 64);
                }
            }
        }
    }
}

#[test]
fn missing_link_prevents_production() {
    assert_eq!(
        guarded(
            &[],
            &[],
            1,
            2,
            |_| unreachable!(),
            |_| unreachable!(),
            |_, _, _| unreachable!()
        ),
        Err(0x18)
    );
}
