use super::*;

#[test]
fn deposit_signer_lanes_and_limit() {
    for tree in [false, true] {
        let mut records = L1Map::default();
        for n in 0..2201 {
            let key = EventKey {
                block_number: n,
                t: 0,
                event: Event::Deposit,
                log_index: 0,
                tx_hash: Digest([4; 32]),
            };
            let mut record = Record::<Payload, Digest, Address, ()>::default();
            let payload = Payload {
                user: Address([3; 20]),
                usd: n,
            };
            let votes = Votes {
                first: L1Map::Small([(Digest([1; 32]), ())].into()),
                second: L1Map::Small([(Address([2; 20]), ())].into()),
            };
            let votes = if tree {
                Votes {
                    first: L1Map::Large([(Digest([1; 32]), ())].into()),
                    second: L1Map::Large([(Address([2; 20]), ())].into()),
                }
            } else {
                votes
            };
            record.votes = if tree {
                L1Map::Large([(payload, votes)].into())
            } else {
                L1Map::Small([(payload, votes)].into())
            };
            if n == 0 {
                record.status = Status::Done(payload);
            }
            records.entry(key).or_insert(record);
            if n >= 2199 {
                for signer in [
                    Signer::First(Digest([1; 32])),
                    Signer::Second(Address([2; 20])),
                ] {
                    let count = tally::count(&records, &signer);
                    assert_eq!(count, n as usize);
                    assert_eq!(count > 2199, n == 2200);
                }
                assert_eq!(tally::count(&records, &Signer::Second(Address([1; 20]))), 0);
            }
        }
    }
}
