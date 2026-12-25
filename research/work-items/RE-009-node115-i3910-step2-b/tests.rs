// MIT. Only the test build instruments the synthetic 992-byte rows.
#[cfg(test)]
mod observed {
    use super::*;
    use std::cell::RefCell;
    use std::io::Write;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    #[derive(Default)]
    struct Trace {
        fault: Option<u64>,
        calls: Vec<(u64, bool)>,
    }

    thread_local! { static LOG: RefCell<Trace> = RefCell::new(Trace::default()); }

    pub fn release(i: u64) {
        let fail = LOG.with_borrow_mut(|t| {
            t.calls.push((i, std::thread::panicking()));
            t.fault == Some(i)
        });
        if fail {
            std::panic::panic_any(i);
        }
    }

    fn store(count: u8) -> Store {
        Store {
            pad: [0; 10],
            reader: Reader {
                bytes: vec![5, 7],
                db: owned::database(),
                flag: count,
            },
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    #[test]
    fn mismatch_and_unwind_suffix() {
        let rt = runtime();
        let mut file = std::fs::File::create("trace.tsv").unwrap();
        writeln!(file, "len\tcapacity\tfault\tresult\trows").unwrap();
        // Request six. The worker returns lengths on both sides of six.
        for n in [0u8, 1, 2, 5, 6, 7] {
            let s = store(n);
            let faults = (0..u64::from(n)).filter(|_| n != 6).map(Some);
            for fault in std::iter::once(None).chain(faults) {
                LOG.set(Trace {
                    fault,
                    calls: vec![],
                });
                let mut f = Box::pin(complete(&s, 8, 13, Extra::default()));
                let outcome = catch_unwind(AssertUnwindSafe(|| rt.block_on(f.as_mut())));
                let tag = match outcome {
                    Err(payload) => {
                        assert_eq!(payload.downcast_ref::<u64>().copied(), fault);
                        let again = catch_unwind(AssertUnwindSafe(|| rt.block_on(f.as_mut())));
                        let Err(e) = again else {
                            panic!("resumed after unwinding")
                        };
                        let text = e
                            .downcast_ref::<&str>()
                            .copied()
                            .or_else(|| e.downcast_ref::<String>().map(String::as_str))
                            .unwrap();
                        assert!(text.contains("after panicking"), "{text}");
                        "unwind"
                    }
                    Ok(Ok(rows)) => {
                        assert_eq!(rows.len(), 6);
                        assert!(LOG.with_borrow(|t| t.calls.is_empty()));
                        drop(rows);
                        "transfer"
                    }
                    Ok(Err(RangeReadError::Gap)) => "gap",
                    _ => panic!("unexpected database error"),
                };
                drop(f);
                assert_eq!(Arc::strong_count(&s.reader.db), 1);
                let calls = LOG.take().calls;
                assert_eq!(calls.len(), n as usize);
                let trace = calls
                    .into_iter()
                    .map(|(i, unwind)| format!("{i}{}", if unwind { 'U' } else { 'N' }))
                    .collect::<Vec<_>>()
                    .join(",");
                let fault = fault.map_or("-".into(), |v| v.to_string());
                writeln!(file, "{n}\t{}\t{fault}\t{tag}\t{trace}", n + 2).unwrap();
            }
        }
    }

    #[test]
    fn held_queue_detach_or_resume() {
        let rt = runtime();
        let _guard = rt.enter();
        for detach in [false, true] {
            let s = store(2);
            let (tx, rx) = sync_channel(1);
            let gate =
                tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(20)));
            let mut cx = Context::from_waker(Waker::noop());
            let mut f = Box::pin(complete(&s, u64::MAX - 1, u64::MAX, Extra::default()));
            for _ in 0..2 {
                assert!(f.as_mut().poll(&mut cx).is_pending());
                assert_eq!(Arc::strong_count(&s.reader.db), 2);
            }
            if detach {
                drop(f);
                assert_eq!(Arc::strong_count(&s.reader.db), 2);
                tx.send(()).unwrap();
                rt.block_on(tokio::task::spawn_blocking(|| ())).unwrap();
            } else {
                tx.send(()).unwrap();
                let Ok(rows) = rt.block_on(f) else {
                    panic!("resume")
                };
                assert_eq!((rows[0].0[0], rows[1].0[0]), (0, 1));
            }
            rt.block_on(gate).unwrap().unwrap();
            assert_eq!(Arc::strong_count(&s.reader.db), 1);
        }
    }

    #[test]
    fn label_survives_worker_failure() {
        let s = store(u8::MAX);
        let result = runtime().block_on(complete(&s, 1, u64::MAX, Extra::default()));
        let Err(RangeReadError::Db(ReaderError::Join(e))) = result else {
            panic!("missing join")
        };
        let msg = e.to_string();
        assert!(msg.starts_with("evm_archive_block BlockReader::range_query_inclusive: task "));
        assert!(msg.contains("panicked with message ") && msg.contains("synthetic worker panic"));
        assert_eq!(Arc::strong_count(&s.reader.db), 1);
    }
}
