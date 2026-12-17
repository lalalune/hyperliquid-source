include!("spot_start_fixture.rs");
use consumer::{Caller, Handoff, Stage};
use std::io::Read;
fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for case in bytes.chunks_exact(202) {
        let input: &[u8; 88] = case[..88].try_into().unwrap();
        let rows = case[88..200].as_chunks::<56>().0;
        let caller = Caller {
            spot_disabled: case[200],
            result: [0xa5; 112],
            scratch: std::array::from_fn(|i| i as u8),
        };
        let mut heap = Trace {
            fail: case[201] as usize,
            ..Trace::default()
        };
        let mut record = vec![];
        let result = fixture(input, &rows[..input[16] as usize], caller, &mut heap);
        match result {
            Ok(Stage::End) => record.push(1),
            Ok(Stage::Convert {
                row,
                identity,
                destination,
            }) => {
                record.push(4);
                record.extend(destination);
                record.extend(row);
                record.extend(identity);
            }
            Ok(Stage::Outer(Handoff::Rejected { descriptor, item })) => {
                record.push(2);
                for word in descriptor {
                    record.extend(word.to_le_bytes());
                }
                record.extend(item);
            }
            Err(Error::Group(ProjectionError::AllocationFailed { bytes: 112 })) => record.push(3),
            other => panic!("{other:?}"),
        }
        record.resize(257, 0);
        for call in heap.calls {
            for word in call {
                record.extend(word.to_le_bytes());
            }
        }
        assert!(record.len() <= 329);
        record.resize(329, 0);
        out.write_all(&record).unwrap();
    }
}
