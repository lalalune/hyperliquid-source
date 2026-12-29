// Synthetic attempts only. The same Rust module is built into node115-base.
mod alert_retry;

use alert_retry::retry_alert;
use anyhow::{Result, anyhow};
use std::cell::Cell;
use std::future::{Future, pending, ready};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::time::{Instant, advance};

fn run(future: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn stop_at_each_success_or_consume_all_four_waits() {
    for success in 1..=6 {
        run(async {
            let mut starts = vec![];
            let begin = Instant::now();
            let result = retry_alert(|| {
                starts.push(begin.elapsed().as_millis());
                let n = starts.len();
                ready(if n == success {
                    Ok(())
                } else {
                    Err(anyhow!("failure {n}"))
                })
            })
            .await;
            println!("success index {success}, attempts at {starts:?} ms, result {result:?}");
            assert_eq!(starts.len(), success.min(5));
            assert_eq!(starts[0], 0);
            for (pair, seconds) in starts.windows(2).zip([1, 2, 4, 8]) {
                // The timer wheel may round up to its next millisecond tick.
                assert!((seconds * 1000..=seconds * 1000 + 1).contains(&(pair[1] - pair[0])));
            }
            if success <= 5 {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "async_sleep_retry retried slack alert for sleep times [1.0, 2.0, 4.0, 8.0] last err failure 5"
                );
            }
        });
    }
}

#[derive(Debug)]
struct Guard(&'static str, Arc<Mutex<Vec<&'static str>>>);

impl std::fmt::Display for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.1.lock().unwrap().push(self.0);
    }
}

#[test]
fn cancel_repeated_request_before_releasing_the_last_error() {
    run(async {
        let log = Arc::new(Mutex::new(vec![]));
        let count = Cell::new(0);
        let mut task = Box::pin(retry_alert(|| {
            let index = count.get();
            count.set(index + 1);
            let log = log.clone();
            async move {
                if index < 2 {
                    return Err(anyhow::Error::msg(Guard(["first", "second"][index], log)));
                }
                let _active = Guard("third pending", log);
                pending::<Result<()>>().await
            }
        }));
        let mut cx = Context::from_waker(Waker::noop());
        for (ms, attempts) in [(0, 1), (999, 1), (3, 2), (1999, 2), (3, 3)] {
            advance(Duration::from_millis(ms)).await;
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(count.get(), attempts);
            let expected: &[&str] = if attempts == 1 { &[] } else { &["first"] };
            assert_eq!(*log.lock().unwrap(), expected);
        }
        drop(task);
        assert_eq!(*log.lock().unwrap(), ["first", "third pending", "second"]);
    });
}
