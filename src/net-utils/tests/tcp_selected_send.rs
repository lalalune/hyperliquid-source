use net_utils::framing::owned_frame_send::Poll;
use net_utils::tcp::{prepare_write, write_frame};
use std::io::{self, ErrorKind, Write};

#[derive(Default)]
struct Split {
    output: Vec<u8>,
    requests: Vec<usize>,
    flushes: usize,
    interrupt: bool,
}
impl Write for Split {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.requests.push(b.len());
        match self.requests.len() {
            1 if self.interrupt => return Err(ErrorKind::Interrupted.into()),
            2 if !self.interrupt => return Err(io::Error::from_raw_os_error(11)),
            _ => {}
        }
        let n = if self.requests.len() == 1 { 3 } else { b.len() };
        self.output.extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn resumed_selection_preserves_prefix_and_charges() {
    for n in [0, 1024, 1025, 65534, 65535, 3_999_996] {
        for port in [3997, 3998, 3999, 4000] {
            let bytes = vec![0x41; n];
            let compressed = n >= 1025 && matches!(port, 3997 | 4000);
            let (mut send, flag) = prepare_write(&bytes, port).unwrap();
            assert_eq!(flag, compressed);
            let mut w = Split::default();
            assert_eq!(send.poll(&mut w).unwrap(), Poll::Pending);
            let first = w.requests[0];
            assert_eq!(send.charged(), first as u64);
            assert_eq!(send.poll(&mut w).unwrap(), Poll::Complete);
            assert_eq!(w.requests[1..3], [first - 3, first - 3]);
            let wire = w.output;
            assert_eq!(send.charged(), wire.len() as u64);
            assert_eq!(first, wire.len().min(4_000_000));
            assert_eq!(&wire[..4], &((wire.len() - 5) as u32).to_be_bytes());
            assert_eq!(wire[4], compressed as u8);
            if compressed {
                assert_eq!(&wire[5..9], &(n as u32).to_le_bytes());
                assert_eq!(
                    net_utils::decompress_size_prepended(&wire[5..], n as u64).unwrap(),
                    bytes
                );
            } else {
                assert_eq!(wire[5..], bytes);
            }
        }
    }
}

#[test]
fn blocking_adapter_retries_interrupt_and_preserves_would_block() {
    let mut w = Split {
        interrupt: true,
        ..Split::default()
    };
    let input = [0x41; 1025];
    let (n, flag) = write_frame(&mut w, &input, 4000).unwrap();
    assert!(flag);
    assert_eq!(w.requests, [n, n]);
    assert_eq!(w.flushes, 1);
    let mut blocked = Split::default();
    let Err(net_utils::TcpError::Write(e)) = write_frame(&mut blocked, &input, 4000) else {
        panic!()
    };
    assert_eq!(e.raw_os_error(), Some(11));
    assert_eq!(blocked.flushes, 0);
}

#[test]
fn expanded_lz4_crosses_chunk_boundary_without_raw_fallback() {
    // Deterministic synthetic bytes with few matches.
    let mut state = 37u32;
    let input: Vec<_> = (0..4_000_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    let (mut send, flag) = prepare_write(&input, 4000).unwrap();
    assert!(flag);
    let mut w = Split::default();
    assert_eq!(send.poll(&mut w).unwrap(), Poll::Pending);
    assert_eq!(send.charged(), 4_000_000);
    assert_eq!(send.poll(&mut w).unwrap(), Poll::Complete);
    let tail = w.output.len() - 4_000_000;
    assert!(tail > 5);
    assert_eq!(w.requests, [4_000_000, 3_999_997, 3_999_997, tail]);
    assert_eq!(send.charged(), w.output.len() as u64);
    assert_eq!(w.output[4], 1);
    assert_eq!(
        net_utils::decompress_size_prepended(&w.output[5..], 4_000_000).unwrap(),
        input
    );
}
