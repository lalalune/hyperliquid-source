use node115_funding_read_reset::{
    CollectedPremium, FoldError, FundingTime, Row, SampleInterval, Sampling,
};

#[test]
fn failed_fold_does_not_publish_partial_row_or_reopen_bucket() {
    let time = FundingTime([1970 << 13 | 17, 1, 1]);
    let mut sampling = Sampling {
        interval: SampleInterval {
            milliseconds: 1000.try_into().unwrap(),
            last_bucket: 0,
        },
        first: FundingTime([7, 99, 55]),
        latest: FundingTime([3, 12, 34]),
    };
    let mut rows = [0, 1, 2].map(|group_word| Row {
        group_word,
        item_count: 2,
        samples: Default::default(),
    });
    let result = sampling.try_sample(
        time,
        time,
        &mut rows,
        &[1, 2, 3],
        || unreachable!(),
        |i, _, _| {
            assert!(i < 2);
            let ids: &[u64] = if i == 0 { &[0, 1] } else { &[0, 2] };
            CollectedPremium::fold(
                vec![],
                ids,
                &Default::default(),
                &[(); 3],
                &[42, 51],
                |key, _, _| Ok::<_, ()>((key == 0).then_some(0.25)),
            )
            .map(|records| (1 << 63, records))
        },
    );
    assert_eq!(result, Err(FoldError::Oracle { index: 2, len: 2 }));
    assert_eq!(rows[0].samples[&0], [0.25]);
    assert!(rows[1..].iter().all(|r| r.samples.is_empty()));
    assert_eq!(sampling.first.0, [7, 99, 55]);
    assert_eq!(sampling.latest.0, [3, 12, 34]);
    assert_eq!(sampling.interval.last_bucket, 1);
    assert!(
        sampling
            .sample(
                time,
                time,
                &mut rows,
                &[(); 3],
                || unreachable!(),
                |_, _, _| unreachable!()
            )
            .is_none()
    );
}
