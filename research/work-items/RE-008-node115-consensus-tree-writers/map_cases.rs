use super::*;

fn signature(v: u8) -> Signature {
    Signature {
        r: [0, 250, 251, 65535],
        s: [65536, u32::MAX as u64, 1 << 32, u64::MAX],
        recovery: v,
    }
}

// Independent wire expectations. Markers and widths are from the registered
// compact writer. The recovery byte is raw even when it is a compact marker.
const LIMBS: &[u8] = &[
    0, 250, 251, 251, 0, 251, 255, 255, 252, 0, 0, 1, 0, 252, 255, 255, 255, 255, 253, 0, 0, 0, 0,
    1, 0, 0, 0, 253, 255, 255, 255, 255, 255, 255, 255, 255,
];

fn sinks() -> (EncVec, EncSize) {
    (
        Buffer {
            header: [0; 2],
            writer: VecWriter { buf: vec![55] },
        },
        Buffer {
            header: [0; 2],
            writer: SizeWriter { bytes_written: 1 },
        },
    )
}

#[test]
fn ordered_keys_and_values() {
    for n in [0, 1, 11, 12, 64, 65, 250, 251, 256] {
        let mut set = BTreeSet::new();
        let mut map = BTreeMap::new();
        let mut qc = Votes::new();
        let mut tc = TimedVotes::new();
        for i in (0..n).rev() {
            let k = [i as u8; 20];
            set.insert(k);
            map.insert(k, 251);
            qc.insert(k, signature(i as u8));
            tc.insert(k, (0, signature(0)));
            tc.insert(k, (65536, signature(i as u8)));
        }
        let mut header = vec![55];
        match n {
            251 => header.extend([251, 251, 0]),
            256 => header.extend([251, 0, 1]),
            _ => header.push(n as u8),
        }
        let [mut keys, mut numbers, mut signed, mut timed] =
            std::array::from_fn(|_| header.clone());
        for i in 0..n {
            for buf in [&mut keys, &mut numbers, &mut signed, &mut timed] {
                buf.extend([i as u8; 20]);
            }
            numbers.extend([251, 251, 0]);
            timed.extend([252, 0, 0, 1, 0]);
            for buf in [&mut signed, &mut timed] {
                buf.extend(LIMBS);
                buf.push(i as u8);
            }
        }

        let (mut b, mut c) = sinks();
        write_tree(&map, &mut b).unwrap();
        count_tree(&map, &mut c).unwrap();
        assert_eq!(b.writer.buf, numbers);
        assert_eq!(c.writer.bytes_written, numbers.len());
        let (mut b, mut c) = sinks();
        write_set(&set, &mut b).unwrap();
        count_set(&set, &mut c).unwrap();
        assert_eq!(b.writer.buf, keys);
        assert_eq!(c.writer.bytes_written, keys.len());

        for is_tc in [false, true] {
            let (mut b, mut c) = sinks();
            let mut other = SizeWriter { bytes_written: 1 };
            let mut r = RefCount {
                header: [0; 2],
                writer: &mut other,
            };
            let want = if is_tc {
                timeout_write(&tc, &mut b).unwrap();
                timeout_count(&tc, &mut c).unwrap();
                timeout_ref(&tc, &mut r).unwrap();
                &timed
            } else {
                cert_write(&qc, &mut b).unwrap();
                cert_count(&qc, &mut c).unwrap();
                cert_ref(&qc, &mut r).unwrap();
                &signed
            };
            assert_eq!(&b.writer.buf, want);
            assert_eq!(c.writer.bytes_written, want.len());
            assert_eq!(other.bytes_written, want.len());
        }
    }
}

#[test]
fn borrowed_timeout_partial_count() {
    let tc = TimedVotes::from([([23; 20], (65536, signature(255)))]);
    let total = 1 + 20 + 5 + LIMBS.len() + 1;
    for (room, consumed) in [
        (0, 0),
        (20, 1),
        (21, 21),
        (25, 22),
        (total - 1, total - 1),
        (total, total),
    ] {
        let mut size = SizeWriter {
            bytes_written: usize::MAX - room,
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            timeout_ref(
                &tc,
                &mut RefCount {
                    header: [0; 2],
                    writer: &mut size,
                },
            )
            .unwrap();
        }));
        assert_eq!(result.is_ok(), room == total);
        assert_eq!(size.bytes_written, usize::MAX - room + consumed);
    }
}
