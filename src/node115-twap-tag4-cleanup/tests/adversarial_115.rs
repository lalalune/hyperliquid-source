use node115_twap_tag4_cleanup::{drain_tag4, Cleanup, Record, Route};

#[test]
fn empty_queue_on_both_routes_reports_zero() {
    for route in [Route::Perpetual, Route::Spot] {
        let mut q = Vec::new();
        let out = drain_tag4(&mut q, route);
        assert!(q.is_empty());
        assert_eq!(
            out,
            Cleanup {
                route,
                original_count: 0,
                released_sizes: Vec::new(),
                second_descriptor_frees: 0,
            }
        );
    }
}

#[test]
fn all_empty_payload_records_count_original_without_releasing() {
    let mut q = vec![
        Record::from_owned_bytes(Vec::new()),
        Record::from_owned_bytes(Vec::new()),
        Record::from_owned_bytes(Vec::new()),
    ];
    let out = drain_tag4(&mut q, Route::Spot);
    assert!(q.is_empty());
    assert_eq!(out.original_count, 3);
    assert!(out.released_sizes.is_empty());
    assert_eq!(out.second_descriptor_frees, 0);
}

#[test]
fn large_mixed_queue_preserves_exact_fifo_release_order() {
    let sizes = [1usize, 0, 64, 0, 0, 1024, 17, 4096];
    let mut q: Vec<Record> = sizes
        .iter()
        .map(|&n| Record::from_owned_bytes(vec![0xaa; n]))
        .collect();
    let out = drain_tag4(&mut q, Route::Perpetual);
    assert!(q.is_empty());
    assert_eq!(out.route, Route::Perpetual);
    assert_eq!(out.original_count, sizes.len());
    assert_eq!(out.released_sizes, vec![1, 64, 1024, 17, 4096]);
    assert_eq!(out.second_descriptor_frees, 0);
}
