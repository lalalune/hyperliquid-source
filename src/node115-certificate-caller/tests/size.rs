use node115_certificate_caller::{
    Block, Parent, Timestamp, serialize_variant_zero, variant_zero_size,
};
use node115_nested_certificate_decision::{
    Certificate,
    sigmap::{SigMap, SigRow},
};

fn simple(sigs: SigMap, hashes: usize) -> Block {
    Block {
        address: [0; 20],
        hashes: vec![[0; 32]; hashes],
        timestamp: Timestamp {
            seconds: 0,
            nanos: 0,
        },
        parent: Parent::Simple(Certificate {
            sigs,
            pair: [0; 2],
            f30: 0,
            f38: 0,
            f40: 0,
            hash: [0; 32],
        }),
    }
}

#[test]
fn both_collection_prefixes_expand_at_251() {
    for n in [0, 1, 250, 251, 252] {
        let rows = (0..n)
            .map(|i| SigRow {
                key: [i as u8; 20],
                sig: [0; 65],
            })
            .collect::<Vec<_>>();
        let tree = simple(SigMap::tree(rows.clone()), n);
        let mut wrapped = rows;
        // An unused wide signature must not affect size or bytes.
        wrapped.push(SigRow {
            key: [255; 20],
            sig: [255; 65],
        });
        wrapped.rotate_right(1);
        if n > 1 {
            wrapped.rotate_right(1);
        }
        let ring = simple(
            SigMap::ring(wrapped, if n > 1 { 2 } else { n }, n).unwrap(),
            n,
        );
        // Empty simple frame, 32 per hash and 20+8+1 per signer.
        let expected = 63 + 61 * n + if n >= 251 { 4 } else { 0 };
        for block in [&tree, &ring] {
            assert_eq!(variant_zero_size(block), Some(expected));
            assert_eq!(serialize_variant_zero(block).len(), expected);
        }
        assert_eq!(serialize_variant_zero(&ring), serialize_variant_zero(&tree));
    }
}

#[test]
fn malformed_live_ring_is_rejected_before_sizing_rows() {
    for (head, len) in [(1, 1), (0, 2)] {
        let block = simple(
            SigMap::Ring {
                rows: vec![SigRow {
                    key: [0; 20],
                    sig: [0; 65],
                }],
                head,
                len,
            },
            0,
        );
        assert_eq!(variant_zero_size(&block), None);
    }
}
