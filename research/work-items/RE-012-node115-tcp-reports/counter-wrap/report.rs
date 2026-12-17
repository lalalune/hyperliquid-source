#[test]
fn wrap_to_report() {
    use super::{Relaxed, Stream};
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    let ip = Ipv4Addr::LOCALHOST;
    let port = 3911;
    let mut reader = Stream::new(std::io::Cursor::new([0u8; 32]), ip, port);
    let mut writer = Stream::new(Vec::<u8>::new(), ip, port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let incoming = writer.traffic_in.clone();
    let outgoing = reader.traffic_out.clone();
    for (handle, seed) in [(&incoming, u64::MAX - 2), (&outgoing, (1 << 63) - 2)] {
        handle.requested.store(seed, Relaxed);
        handle.previous.store(seed, Relaxed);
    }
    // Read the actual endpoints of the time interval to avoid timing tolerances.
    let sample = |future: bool, expected: [(u64, u64); 2]| {
        let now = Instant::now();
        let start = if future {
            now + Duration::from_secs(3600)
        } else {
            now - Duration::from_secs(2)
        };
        *incoming.sampled_at.lock() = start;
        *outgoing.sampled_at.lock() = start;
        let rows = traffic_report();
        assert_eq!(rows.len(), 2);
        for ((dir, handle), (count, delta)) in
            [(Direction::In, &incoming), (Direction::Out, &outgoing)]
                .into_iter()
                .zip(expected)
        {
            let rate = rows.iter().find(|r| r.0 == (ip, port, dir)).unwrap().1;
            assert_eq!(handle.requested.load(Relaxed), count);
            assert_eq!(handle.previous.load(Relaxed), count);
            let end = *handle.sampled_at.lock();
            assert!(end >= now && end <= Instant::now());
            if future {
                if delta == 0 {
                    assert!(rate.is_nan());
                } else {
                    assert_eq!(rate, f64::INFINITY);
                }
            } else {
                let seconds = end.duration_since(start).as_secs_f64();
                let expected = delta as f64 / seconds / 1e6;
                assert_eq!(rate.to_bits(), expected.to_bits());
            }
            println!("{dir:?} cumulative=baseline={count} delta={delta} rate={rate}");
        }
        let json = serde_json::to_string(&traffic_rows(rows)).unwrap();
        println!("{json}");
        assert_eq!(json.matches("null").count(), if future { 2 } else { 0 });
    };

    runtime.block_on(async {
        reader.read_header().await.unwrap();
        writer.write_chunk(&[0; 5]).await.unwrap();
    });
    let high = (1u64 << 63) + 3;
    sample(false, [(2, 0), (high, 5)]);
    drop(reader);
    drop(writer);
    let mut next = Stream::new(std::io::Cursor::new([0u8; 32]), ip, port);
    assert_eq!(next.totals(Direction::In).requested, 2);
    assert_eq!(next.totals(Direction::Out).requested, high);
    runtime.block_on(next.read_header()).unwrap();
    sample(false, [(7, 5), (high, 0)]);

    // Two different nonfinite values must survive sorting as separate rows.
    outgoing.requested.store(u64::MAX - 2, Relaxed);
    outgoing.previous.store(u64::MAX - 2, Relaxed);
    let mut sink = Stream::new(Vec::<u8>::new(), ip, port);
    runtime.block_on(sink.write_chunk(&[0; 5])).unwrap();
    runtime.block_on(next.read_header()).unwrap();
    sample(true, [(12, 5), (2, 0)]);
    runtime.block_on(sink.write_chunk(&[0; 5])).unwrap();
    sample(false, [(12, 0), (7, 5)]);
}
