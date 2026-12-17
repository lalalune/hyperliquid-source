include!("spot_scale_fixture.rs");
use consumer::{Caller, Handoff, Scaled, SpotMetadata};
use std::io::Read;
fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for case in bytes[160..].chunks_exact(226) {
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
        let mut decimals = [[250, 251]; 8];
        let index = (rows[0][32] - 16) as usize;
        decimals[5 + index * 2][0] = case[222];
        decimals[1 + index][1] = case[223];
        let metadata = SpotMetadata {
            quote_tokens: &[1, 2],
            decimals: &decimals[..case[224] as usize],
        };
        let result = fixture(
            &metadata,
            case[202..222].try_into().unwrap(),
            bytes[..160].as_chunks::<20>().0.try_into().unwrap(),
            input,
            &rows[..input[16] as usize],
            caller,
            &mut heap,
        );
        match result {
            Ok(Scaled::End) => record.push(1),
            Err(Error::Row {
                index: 0,
                cause: AdmissionError::Spot(Bounds::Token),
            }) => record.push(5),
            Err(Error::Row {
                index: 0,
                cause: AdmissionError::InvalidDecimals,
            }) => record.push(6),
            Ok(Scaled::Ready(order)) => {
                record.push(4);
                record.extend(order.destination);
                record.extend(order.slot);
                record.extend(order.market.to_le_bytes());
                record.extend(order.price.to_le_bytes());
                record.extend(order.lots.to_le_bytes());
                assert_eq!(order.identity, case[202..222]);
            }
            Ok(Scaled::Outer(Handoff::Rejected { descriptor, item })) => {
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
