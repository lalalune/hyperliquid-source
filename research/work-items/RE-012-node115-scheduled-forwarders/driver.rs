//! Timestamp and order comparison plus a real paused Tokio channel pair.
use net_utils::channel::unbounded;
use node_runtime::channel::forward_scheduled;
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::{Future, poll_fn},
    io::{self, BufRead},
    task::{Context, Poll, Waker},
    time::Duration,
};

fn compare(line: &str) {
    let mut args = line.split('\t');
    let kind = args.next().unwrap();
    let fail: usize = args.next().unwrap().parse().unwrap();
    let close: u8 = args.next().unwrap().parse().unwrap();
    let mut input = VecDeque::new();
    let mut samples = VecDeque::new();
    for (j, field) in args.enumerate() {
        let [r, w, due, sample] = field.split(',').collect::<Vec<_>>()[..] else {
            panic!()
        };
        input.push_back((
            r.parse::<u8>().unwrap(),
            Some((due.parse().unwrap(), j + 1)),
        ));
        samples.push_back((sample.parse().unwrap(), w.parse::<u8>().unwrap()));
    }
    input.push_back((close, None));
    let log = RefCell::new(Vec::new());
    let waits = std::cell::Cell::new(0);
    let mut worker = std::pin::pin!(forward_scheduled(
        async || {
            let (mut polls, item) = input.pop_front().unwrap();
            poll_fn(|_| {
                if polls != 0 {
                    polls -= 1;
                    log.borrow_mut().push("r".to_string());
                    Poll::Pending
                } else {
                    log.borrow_mut()
                        .push(if item.is_some() { "R" } else { "E" }.to_string());
                    Poll::Ready(item)
                }
            })
            .await
        },
        |j| {
            log.borrow_mut().push(format!("S{j}"));
            j != fail
        },
        || {
            let (stamp, n) = samples.pop_front().unwrap();
            log.borrow_mut().push("N".to_string());
            waits.set(n);
            stamp
        },
        |d| {
            log.borrow_mut()
                .push(format!("W{}.{:09}", d.as_secs(), d.subsec_nanos()));
            poll_fn(|_| {
                if waits.get() != 0 {
                    waits.set(waits.get() - 1);
                    log.borrow_mut().push("t".to_string());
                    Poll::Pending
                } else {
                    log.borrow_mut().push("T".to_string());
                    Poll::Ready(())
                }
            })
        }
    ));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100 {
        if worker.as_mut().poll(&mut cx).is_ready() {
            println!("{kind}\t{}", log.borrow().join("|"));
            return;
        }
        log.borrow_mut().push("P".to_string());
    }
    panic!("unbounded polls")
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn main() {
    for line in io::stdin().lock().lines().map(Result::unwrap) {
        compare(&line);
    }
    let (input, mut worker_rx) = unbounded();
    let (worker_tx, mut output) = unbounded();
    let future = "2026-01-01T00:00:01".parse().unwrap();
    let origin = "2026-01-01T00:00:00".parse().unwrap();
    assert!(input.send((future, 0_usize)));
    for i in 1..=5001 {
        assert!(input.send((origin, i)));
    }
    assert_eq!(worker_rx.pending(), 5002);
    drop(input);
    let worker = tokio::spawn(forward_scheduled(
        async move || worker_rx.recv().await,
        move |i| worker_tx.send(i),
        move || origin,
        tokio::time::sleep,
    ));
    tokio::task::yield_now().await;
    assert_eq!(output.pending(), 0);
    tokio::time::advance(Duration::from_millis(999)).await;
    tokio::task::yield_now().await;
    assert_eq!(output.pending(), 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    worker.await.unwrap();
    assert_eq!(output.pending(), 5002);
    for i in 0..5002 {
        assert_eq!(output.recv().await, Some(i));
    }
    assert_eq!(output.recv().await, None);
    eprintln!("paused Tokio channel, 5002 ordered items, no sends through 999 ms, EOF");
}
