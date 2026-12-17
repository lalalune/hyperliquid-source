//! Run the reconstructed stream in memory. Supply deterministic sampler decisions.
#[allow(dead_code, unused_imports)]
#[path = "../../../../src/net-utils/src/tcp"]
mod tcp {
    use net_utils::{
        compress_prepend_size, decompress_size_prepended,
        tcp::{Direction, TcpError},
    };
    use node115_tcp_frame_plan::{CHUNK_BYTES, Header, OverLimit, admit};
    pub mod asynchronous;
    mod deadline;
    mod incoming;
    mod listener;
    use net_utils::tcp::{
        ACCEPT_RETRY_SLEEP_SECS, LZ4_STATS_WINDOW_SECS, TRAFFIC_RECORDER_WINDOW_SECS,
    };
}

#[path = "../../../../src/net-utils/src/ip_semaphore/observer.rs"]
mod observer;

mod ip_semaphore {
    pub use super::observer::Observer;
    use std::{cell::Cell, num::NonZeroUsize};

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    pub fn calls() -> usize {
        CALLS.get()
    }

    pub fn sample_one_in(divisor: NonZeroUsize) -> bool {
        assert_eq!(divisor.get(), 50);
        let i = calls();
        CALLS.set(i + 1);
        // Miss the first pair, then select both directions.
        [49usize, 1, 0, 50, 100, 0, 150][i] % divisor.get() == 0
    }
}

use global_constants::AwsName;
use ip_semaphore::calls;
use net_utils::tcp::Direction::{In, Out};
use std::net::Ipv4Addr;
use tcp::asynchronous::{Stream, compression_timing, sample_compression};

async fn exercise() {
    let ip = |n| Ipv4Addr::new(192, 0, 2, n);
    let port = 4002;
    let snapshot = |dir| compression_timing(dir, port, AwsName::NvMainnet);
    let data = vec![0x41; 1025];
    for i in 1..=3 {
        let (a, b) = tokio::io::duplex(4096);
        let mut tx = Stream::new(a, ip(i), port);
        let mut rx = Stream::new(b, ip(i + 3), port);
        tx.write_frame(&data[..1024], None).await.unwrap();
        assert_eq!(rx.read_frame(1025, false).await.unwrap(), data[..1024]);
        assert_eq!(calls(), (i as usize - 1) * 2);
        tx.write_frame(&data, None).await.unwrap();
        assert_eq!(rx.read_frame(1025, false).await.unwrap(), data);
        assert_eq!(calls(), i as usize * 2);
        assert_eq!(tx.totals(Out).raw, 1025);
        assert_eq!(rx.totals(In).blocks, 1);
        for dir in [In, Out] {
            let state = snapshot(dir);
            if i == 1 {
                assert!(state.is_none());
            } else {
                let state = state.unwrap();
                assert_eq!(state.day.calls, u64::from(i - 1));
                assert_eq!(state.day.count, u64::from(i - 1) * 50);
                assert!(state.day.sum.is_finite() && state.day.sum >= 0.0);
            }
        }
    }
    let bad = [0, 0, 0, 3, 1, 1, 0, 0];
    let mut rx = Stream::new(&bad[..], ip(7), port);
    assert!(rx.read_frame(1025, false).await.is_err());
    assert_eq!(rx.totals(In).blocks, 0);
    assert_eq!(calls(), 6);
    let (a, b) = tokio::io::duplex(16);
    drop(b);
    let mut tx = Stream::new(a, ip(8), port);
    assert!(tx.write_frame(&data, None).await.is_err());
    assert_eq!(calls(), 7);
    assert_eq!(tx.totals(Out).blocks, 1);
    let before = snapshot(Out).unwrap();
    assert_eq!((before.day.calls, before.day.count), (3, 150));
    let (rows, total) = sample_compression();
    assert_eq!(rows.len(), 7);
    assert_eq!(total.unwrap().blocks, 7);
    assert_eq!(snapshot(Out).unwrap(), before);
    assert_eq!(tx.totals(Out).blocks, 0);
    println!("7 compressed blocks, 7 draws, 5 selected, 7 IP rows, 2 timing keys");
    let mut factors = String::new();
    for aws in AwsName::ALL {
        let state = compression_timing(In, port, aws).unwrap();
        assert_eq!(state.secondary_seconds, 0.5);
        factors.push(match state.primary_seconds {
            0.05 => '1',
            0.25 => '5',
            _ => panic!("unexpected primary"),
        });
    }
    println!("Factors {factors}");
}

fn main() {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(exercise());
}
