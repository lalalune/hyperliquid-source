#[path = "../src/workspace.rs"]
mod workspace;
use node115_tcp_compression_plan::{Codec, Error, Plan, plan};
use std::cell::RefCell;
use workspace::{EncodeError, encode_with};

#[derive(Debug)]
struct Storage<'a>(Vec<u8>, &'a RefCell<Vec<usize>>);
impl AsMut<[u8]> for Storage<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}
impl Drop for Storage<'_> {
    fn drop(&mut self) {
        self.1.borrow_mut().push(self.0.len());
    }
}

#[test]
fn allocation_edges_and_codec_lifetime() {
    for (n, bytes, align, codec) in [
        (65534, 8192, 2, Codec::SmallTable),
        (65535, 16384, 4, Codec::LargeTable),
    ] {
        let Plan::Compress(p) = plan(n, 4000).unwrap() else {
            panic!()
        };
        let cap = n * 110 / 100 + 24;
        for stage in 0..4 {
            let drops = RefCell::new(Vec::new());
            let mut requests = Vec::new();
            let mut reports = Vec::new();
            let result = encode_with(
                p,
                |size, alignment| {
                    requests.push((size, alignment));
                    (requests.len() != stage + 1).then(|| Storage(vec![0; size as usize], &drops))
                },
                |kind, sink, table| {
                    assert!(stage >= 2 && drops.borrow().is_empty());
                    assert_eq!(
                        (kind, sink.len(), table.len()),
                        (codec, cap as usize - 4, bytes)
                    );
                    sink[0] = 42;
                    if stage == 2 { (1, u64::MAX) } else { (0, 1) }
                },
                |mut owner, length| {
                    assert_eq!(*drops.borrow(), [bytes]);
                    assert_eq!(length, 5);
                    owner.0.truncate(5);
                    Some(owner)
                },
                |raw, encoded| reports.push((raw, encoded)),
            );
            let expected = [(cap, 1), (bytes as u64, align)];
            assert_eq!(requests, expected[..(stage + 1).min(2)]);
            match stage {
                0 | 1 => {
                    let (bytes, align) = expected[stage];
                    assert_eq!(
                        result.unwrap_err(),
                        EncodeError::AllocationFailed { bytes, align }
                    );
                    println!("null {n} {stage} {bytes} {align}");
                    assert_eq!(*drops.borrow(), [cap as usize][..stage]);
                }
                2 => {
                    assert_eq!(
                        result.unwrap_err(),
                        EncodeError::Finish(Error::CodecFailure)
                    );
                    assert_eq!(*drops.borrow(), [bytes, cap as usize]);
                }
                _ => {
                    let (frame, owner) = result.unwrap();
                    assert_eq!(reports, [(n, 5)]);
                    assert_eq!(owner.0, [n as u8, 255, 0, 0, 42]);
                    assert_eq!(frame.header, [0, 0, 0, 5, 1]);
                    continue;
                }
            }
            assert!(reports.is_empty());
        }
    }
}
