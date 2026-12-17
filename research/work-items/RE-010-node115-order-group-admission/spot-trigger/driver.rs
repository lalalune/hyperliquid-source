use consumer::{SpotChecked, SpotChecks};
use std::cell::RefCell;
struct Query(u8, RefCell<Vec<u8>>);
impl SpotChecks for Query {
    fn blocked_market(&self, m: u64) -> bool {
        self.1.borrow_mut().push(m as u8 + 10);
        self.0 == 0
    }
    fn blocked_user(&self, id: &[u8; 20]) -> bool {
        assert_eq!(id, &[3; 20]);
        self.1.borrow_mut().push(20);
        self.0 == 1
    }
    fn token_class(&self, t: u64) -> u8 {
        self.1.borrow_mut().push(30 + t as u8);
        match self.0 {
            2 => 1,
            3 | 4 => 2,
            _ => 0,
        }
    }
    fn restrict_other_classes(&self) -> bool {
        self.1.borrow_mut().push(40);
        self.0 == 3
    }
    fn blocked_token(&self, t: u64) -> bool {
        self.1.borrow_mut().push(50 + t as u8);
        self.0 == 5
    }
    fn capacity(&self, t: u64) -> Option<u64> {
        self.1.borrow_mut().push(60 + t as u8);
        (self.0 != 6).then_some(if self.0 == 10 { u64::MAX } else { 11 })
    }
    fn amount(&self, t: u64, lots: u64) -> Option<u64> {
        self.1.borrow_mut().push(70 + t as u8);
        (self.0 != 7).then_some(lots)
    }
}
include!("spot_trigger_fixture.rs");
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
        let query = Query(case[225], RefCell::default());
        let result = fixture(
            &metadata,
            case[202..222].try_into().unwrap(),
            bytes[..160].as_chunks::<20>().0.try_into().unwrap(),
            input,
            &rows[..input[16] as usize],
            caller,
            &mut heap,
        );
        match result.and_then(|v| v.check_spot(input, &mut heap, &query)) {
            Ok(SpotChecked::End) => record.push(1),
            Err(Error::Row {
                index: 0,
                cause: AdmissionError::Spot(Bounds::Token),
            }) => record.push(5),
            Err(Error::Row {
                index: 0,
                cause: AdmissionError::InvalidDecimals,
            }) => record.push(6),
            Ok(SpotChecked::Continue {
                identity,
                market,
                price,
                lots,
                slot,
                destination,
                variant,
                ..
            }) => {
                record.push(4);
                record.extend(destination);
                record.extend(slot);
                record.extend(market.to_le_bytes());
                record.extend(price.to_le_bytes());
                record.extend(lots.to_le_bytes());
                record.extend(variant);
                assert_eq!(identity, case[202..222]);
            }
            Ok(SpotChecked::Outer(Handoff::Rejected { descriptor, item })) => {
                record.push(2);
                for word in descriptor {
                    record.extend(word.to_le_bytes());
                }
                record.extend(item);
            }
            Err(Error::Group(ProjectionError::AllocationFailed { bytes: 112 })) => record.push(3),
            other => panic!("{other:?}"),
        }
        record.resize(265, 0);
        for call in heap.calls {
            for word in call {
                record.extend(word.to_le_bytes());
            }
        }
        assert!(record.len() <= 337);
        record.resize(337, 0);
        record.extend(query.1.into_inner());
        record.resize(345, 0);
        out.write_all(&record).unwrap();
    }
}
