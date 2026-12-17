#[test]
fn round_widths_and_signature_offset() {
    for (round, prefix) in [
        (0, vec![0]),
        (250, vec![250]),
        (251, vec![251, 251, 0]),
        (65535, vec![251, 255, 255]),
        (65536, vec![252, 0, 0, 1, 0]),
        (u32::MAX as u64, vec![252, 255, 255, 255, 255]),
        (1 << 32, vec![253, 0, 0, 0, 0, 1, 0, 0, 0]),
        (u64::MAX, vec![253, 255, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        let mut pair = (round, sig());
        pair.1.recovery = 0xa5;
        let mut owned = EncSize {
            header: [0; 2],
            writer: SizeWriter { bytes_written: 17 },
        };
        let mut count = SizeWriter { bytes_written: 17 };
        let mut borrowed = RefCount {
            header: [0; 2],
            writer: &mut count,
        };
        round_count(&pair, &mut owned).unwrap();
        round_ref(&pair, &mut borrowed).unwrap();
        let mut expected = vec![1];
        expected.extend(0..20);
        expected.extend(prefix);
        expected.extend(&ENCODED[..ENCODED.len() - 1]);
        expected.push(0xa5);
        let mut sink = EncVec {
            header: [0; 2],
            writer: VecWriter { buf: Vec::new() },
        };
        let address = std::array::from_fn(|i| i as u8);
        tc_buffer(&VecDeque::from([(address, pair)]), &mut sink).unwrap();
        assert_eq!(sink.writer.buf, expected);
        assert_eq!(owned.writer.bytes_written, 17 + expected.len() - 21);
        assert_eq!(count.bytes_written, owned.writer.bytes_written);
    }
}

#[test]
fn checked_count_at_round_and_recovery() {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let pair = (251, sig());
    for room in [0, 1, 2, 3 + ENCODED.len() - 1, 3 + ENCODED.len()] {
        let start = usize::MAX - room;
        let mut owned = EncSize {
            header: [0; 2],
            writer: SizeWriter {
                bytes_written: start,
            },
        };
        let mut count = SizeWriter {
            bytes_written: start,
        };
        let mut borrowed = RefCount {
            header: [0; 2],
            writer: &mut count,
        };
        let full = room == 3 + ENCODED.len();
        assert_eq!(
            catch_unwind(AssertUnwindSafe(|| round_count(&pair, &mut owned).unwrap())).is_ok(),
            full
        );
        assert_eq!(
            catch_unwind(AssertUnwindSafe(|| round_ref(&pair, &mut borrowed).unwrap())).is_ok(),
            full
        );
        // The marker is counted before the 2-byte payload is attempted.
        let end = if room == 2 { start + 1 } else { usize::MAX };
        assert_eq!(owned.writer.bytes_written, end);
        assert_eq!(count.bytes_written, end);
    }
}
