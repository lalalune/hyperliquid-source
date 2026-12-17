//! RE-008 #115. Two 251-input timeout collections with identical wire sizes.
use node115_consensus::{
    Certificate, SigningMessage, TimeoutEntry,
    certificate_caller::{
        Block, Parent, TimeoutRow, Timestamp, count_timeout_bytes, variant_zero_size,
    },
    nested_certificate::sigmap::SigMap,
    select_highest_qc_timeout,
};

fn vote(id: u8, round: u64) -> TimeoutEntry<Certificate> {
    let mut signer = [0; 20];
    signer[19] = id;
    TimeoutEntry {
        signer,
        timeout_round: 251,
        high_qc_round: round,
        stake_lookup_round: 0,
        high_qc: Certificate {
            sigs: SigMap::empty_ring(),
            pair: [0; 2],
            f30: round,
            f38: 0,
            f40: 0,
            hash: [0; 32],
        },
        signature: [0; 65],
    }
}

#[test]
fn compacted_count_and_last_signed_row_survive_equal_size_encoding() {
    for duplicate in [false, true] {
        let mut votes: Vec<_> = (0..250).rev().map(|id| vote(id, 250)).collect();
        let mut last = if duplicate {
            vote(249, 249)
        } else {
            vote(250, 250)
        };
        if duplicate {
            // Four wide limbs add 32 bytes, exactly one short row and two count bytes.
            for i in 0..4 {
                last.signature[8 * i] = i as u8;
                last.signature[8 * i + 4] = 1;
            }
            last.signature[64] = 0xfd;
        }
        votes.push(last);
        let tc = select_highest_qc_timeout(251, &votes).unwrap();
        let rows: Vec<_> = tc
            .signers
            .into_iter()
            .map(|s| TimeoutRow {
                key: s.signer,
                value: s.high_qc_round,
                signature: s.signature,
            })
            .collect();

        // Only the compact count fits before the first 20-byte address.
        let mut counter = u64::MAX - 3;
        assert_eq!(count_timeout_bytes(&mut counter, &rows), None);
        assert_eq!(counter, if duplicate { u64::MAX - 2 } else { u64::MAX });

        let block = Block {
            address: [0; 20],
            hashes: vec![],
            timestamp: Timestamp {
                seconds: 0,
                nanos: 0,
            },
            parent: Parent::Composite {
                primary: tc.high_qc,
                round: tc.round,
                timeout_rows: rows,
                optional: None,
            },
        };
        let mut expected = vec![0; 24]; // Variant, address, hash count and timestamp.
        expected.extend([1, 251, 251, 0, 0, 0, 250]); // Composite, round, pair, winning QC round.
        expected.extend([0; 35]); // Remaining QC fields, hash and empty signature map.
        if duplicate {
            expected.push(250);
        } else {
            expected.extend([251, 251, 0]);
        }
        let count = if duplicate { 250 } else { 251 };
        for id in 0..count {
            expected.extend([0; 19]);
            expected.push(id);
            if duplicate && id == 249 {
                expected.push(249);
                for i in 0..4 {
                    expected.extend([253, i, 0, 0, 0, 1, 0, 0, 0]);
                }
                expected.extend([0, 0, 0, 0, 253]);
            } else {
                expected.push(250);
                expected.extend([0; 9]);
            }
        }
        expected.push(0); // No optional QC.
        assert_eq!(variant_zero_size(&block), Some(7600));
        let actual = SigningMessage::Block(&block)
            .encode_signing_bytes()
            .unwrap();
        assert_eq!(expected.len(), 7600);
        assert_eq!(actual.len(), expected.len());
        for (offset, (got, want)) in actual.iter().zip(&expected).enumerate() {
            assert_eq!(got, want, "duplicate={duplicate}, offset={offset}");
        }
    }
}
