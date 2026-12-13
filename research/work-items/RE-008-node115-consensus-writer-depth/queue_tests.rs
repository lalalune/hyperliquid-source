use cs_bincode_enc::*;
use std::collections::VecDeque;

fn sig() -> Signature {
    Signature {
        r: [0, 250, 251, 65535],
        s: [65536, u32::MAX as u64, 1 << 32, u64::MAX],
        recovery: 1,
    }
}

const ENCODED: &[u8] = &[
    0, 250, 251, 251, 0, 251, 255, 255, 252, 0, 0, 1, 0, 252, 255, 255, 255, 255, 253, 0, 0, 0, 0,
    1, 0, 0, 0, 253, 255, 255, 255, 255, 255, 255, 255, 255, 1,
];

#[test]
fn wrapped_and_empty_queues() {
    // Wrap across the allocation, retain repeated keys and insertion order.
    let mut qc = VecDeque::with_capacity(3);
    let mut tc = VecDeque::with_capacity(3);
    qc.push_back(([0; 20], sig()));
    tc.push_back(([0; 20], (0, sig())));
    for key in [3, 1] {
        qc.push_back(([key; 20], sig()));
        tc.push_back(([key; 20], (251, sig())));
    }
    qc.pop_front();
    tc.pop_front();
    qc.push_back(([3; 20], sig()));
    tc.push_back(([3; 20], (251, sig())));
    assert!(!qc.as_slices().1.is_empty() && !tc.as_slices().1.is_empty());
    for keys in [&[3u8, 1, 3][..], &[]] {
        for timed in [false, true] {
            let mut bytes = EncVec {
                header: [9, 7],
                writer: VecWriter { buf: vec![0xaa] },
            };
            let mut size = EncSize {
                header: [9, 7],
                writer: SizeWriter { bytes_written: 1 },
            };
            let mut external = SizeWriter { bytes_written: 1 };
            let mut borrowed = RefCount {
                header: [9, 7],
                writer: &mut external,
            };
            if timed {
                tc_buffer(&tc, &mut bytes).unwrap();
                tc_count(&tc, &mut size).unwrap();
                tc_borrow(&tc, &mut borrowed).unwrap();
            } else {
                qc_buffer(&qc, &mut bytes).unwrap();
                qc_count(&qc, &mut size).unwrap();
                qc_borrow(&qc, &mut borrowed).unwrap();
            }
            let mut want = vec![0xaa, keys.len() as u8];
            for &key in keys {
                want.extend([key; 20]);
                if timed {
                    want.extend([251, 251, 0]);
                }
                want.extend(ENCODED);
            }
            assert_eq!(bytes.writer.buf, want);
            assert_eq!(size.writer.bytes_written, want.len());
            assert_eq!(external.bytes_written, want.len());
        }
        qc.clear();
        tc.clear();
    }
}
