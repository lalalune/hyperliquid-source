// SPDX-License-Identifier: MIT
//! Observe real bounded channels at block growth and release boundaries.
use msg::Msg;
use std::sync::Arc;
use tokio::sync::mpsc::{self, observer, Sender};

fn post(tx: &Sender<Msg>, frame: &Arc<String>, i: usize) {
    let message = Msg(frame.clone(), 500_000 + i as u64, 999_999_999 - i as u32);
    assert!(tx.try_send(message).is_ok());
}

fn nest(tx: &Sender<Msg>, frame: &Arc<String>, site: u8, range: std::ops::Range<usize>) {
    let tx = tx.clone();
    let frame = frame.clone();
    observer::schedule(site, move || {
        for i in range {
            post(&tx, &frame, i);
        }
    });
}

fn run(name: &str, n: usize) {
    let total = match name {
        "grow" => 32 * (n + 1),
        "tail" => 33 * n,
        _ => 34,
    };
    let frame = Arc::new(String::from("queue"));
    let (tx, mut rx) = mpsc::channel::<Msg>(total);
    // Drop activity of the preceding channel is outside the measured interval.
    let _ = observer::take();
    for i in 0..31 {
        post(&tx, &frame, i);
    }
    if name == "tail" {
        // Reserve slot 31 but fill later blocks before publishing it.
        nest(&tx, &frame, b'p', 32..32 * n);
    }
    post(&tx, &frame, 31);
    let label = if name == "grow" || name == "tail" {
        let first = if name == "grow" { 32 } else { 32 * n };
        let event = if name == "grow" { b'a' } else { b't' };
        for i in first + 1..first + n {
            nest(&tx, &frame, event, i..i + 1);
        }
        post(&tx, &frame, first);
        for i in first + n..total {
            post(&tx, &frame, i);
        }
        format!("{name}-{n}")
    } else {
        let event = if name == "before" { b'b' } else { b'w' };
        nest(&tx, &frame, event, 33..34);
        post(&tx, &frame, 32);
        name.to_string()
    };
    assert_eq!(tx.capacity(), 0);
    assert_eq!(Arc::strong_count(&frame), total + 1);
    println!("{label}\t{total}\t{}", observer::take());
    for i in 0..total {
        let Msg(item, seconds, nanos) = rx.try_recv().unwrap();
        assert!(Arc::ptr_eq(&item, &frame));
        assert_eq!(
            (seconds, nanos),
            (500_000 + i as u64, 999_999_999 - i as u32)
        );
        drop(item);
        assert_eq!(Arc::strong_count(&frame), total - i);
    }
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(tx.capacity(), total);
}

fn main() {
    assert_eq!(std::mem::size_of::<Msg>(), 24);
    for n in 1..=8 {
        run("grow", n);
    }
    run("before", 2);
    run("after", 2);
    for n in 2..=8 {
        run("tail", n);
    }
}
