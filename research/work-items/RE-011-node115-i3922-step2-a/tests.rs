// MIT. Test-only outcomes injected below the archive worker.
#[inline(never)]
fn lookup(reader: &Reader, height: u64) -> Result<Block, InvalidBlockHeight> {
    assert_eq!(reader.bytes, [1, 2, 3]);
    match reader.flag {
        0 => Err(InvalidBlockHeight(height)),
        1 => Ok(Block::A([height; 123])),
        2 => Ok(Block::B([height; 123])),
        3 => panic!("synthetic lookup failure"),
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of, size_of_val};
    use std::pin::pin;
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    const IP: Extra17 = Extra17::V4(std::net::Ipv4Addr::UNSPECIFIED);
    const MAX: u64 = u64::MAX;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    #[test]
    fn frame_sizes_and_absent_without_runtime() {
        let s = store(3);
        assert_eq!(offset_of!(Store, reader), 0x50);
        assert_eq!(offset_of!(Reader, db), 0x18);
        assert_eq!(size_of::<Reader>(), 40);
        assert_eq!(size_of::<Block>(), 992);
        assert_eq!(size_of::<ReaderError>(), 32);
        assert_eq!(size_of::<StoreErr>(), 96);
        assert_eq!(size_of_val(&block(s.reader.clone(), 0, IP)), 192);
        let f = get_block_at(&s, BlockTag::Pending, MAX, IP);
        assert_eq!(size_of_val(&f), 248);
        let result = pin!(f).poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(result, Poll::Ready(Ok(None))));
        assert_eq!(Arc::strong_count(&s.reader.db), 1);
    }

    #[test]
    fn selectors_preserve_both_rows_and_missing_height() {
        use BlockTag::*;
        runtime().block_on(async {
            for (tag, expected) in [
                (Latest, MAX), (Finalized, MAX), (Safe, MAX), (Earliest, 0),
                (Number(0), 0), (Number(1), 1), (Number(MAX), MAX),
            ] {
                for variant in 0..3 {
                    let s = store(variant);
                    let out = get_block_at(&s, tag, MAX, Extra17::from([0; 16])).await;
                    match (variant, out) {
                        (0, Err(StoreErr::E39(ReaderError::InvalidHeight(h)))) => {
                            assert_eq!(h, expected)
                        }
                        (1, Ok(Some(Block::A(words)))) | (2, Ok(Some(Block::B(words)))) => {
                            assert_eq!(words, [expected; 123])
                        }
                        _ => panic!("selector or error projection"),
                    }
                    assert_eq!(Arc::strong_count(&s.reader.db), 1);
                }
            }
        });
    }

    #[test]
    fn queued_resume_and_cancellation() {
        let rt = runtime();
        let _guard = rt.enter();
        for cancel in [false, true] {
            let s = store(1);
            let (tx, rx) = sync_channel(1);
            let gate = tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(30)));
            let mut cx = Context::from_waker(Waker::noop());
            let mut f = Box::pin(get_block_at(&s, BlockTag::Number(MAX), 0, IP));
            for _ in 0..2 {
                assert!(f.as_mut().poll(&mut cx).is_pending());
                assert_eq!(Arc::strong_count(&s.reader.db), 2);
            }
            if cancel {
                drop(f);
                // Dropping the join handle detaches the still queued worker.
                assert_eq!(Arc::strong_count(&s.reader.db), 2);
                tx.send(()).unwrap();
                rt.block_on(tokio::task::spawn_blocking(|| ())).unwrap();
            } else {
                tx.send(()).unwrap();
                let Ok(Some(Block::A(row))) = rt.block_on(f) else { panic!() };
                assert_eq!(row[0], MAX);
            }
            rt.block_on(gate).unwrap().unwrap();
            assert_eq!(Arc::strong_count(&s.reader.db), 1);
        }
    }

    #[test]
    fn worker_error_crosses_both_layers() {
        let s = store(3);
        let result = runtime().block_on(get_block_at(&s, BlockTag::Earliest, 1, IP));
        let Err(StoreErr::E39(ReaderError::Join(error))) = result else { panic!() };
        assert!(error.to_string().starts_with("evm_archive_block BlockReader::block: "));
        assert!(error.to_string().contains("synthetic lookup failure"));
        assert_eq!(Arc::strong_count(&s.reader.db), 1);
    }
}
