#[allow(dead_code)]
#[path = "../src/main.rs"]
mod original;

use node115_risk_outcome_rmp::{OutcomeDeployer, OutcomeEntry, OutcomeSpec};
use original::book;
use rmp_serde::{to_vec, to_vec_named};

fn wire(entry: &book::OutcomeEntry) -> OutcomeEntry<'_, book::SideMap> {
    let spec = &entry.spec;
    OutcomeEntry {
        spec: OutcomeSpec {
            sides: &spec.sides,
            name: &spec.name,
            description: &spec.description,
            deployer: spec.deployer.as_ref().map(|v| OutcomeDeployer(v.0.into())),
            fee: spec.fee,
        },
        fee: entry.fee,
        description: &entry.description,
    }
}

#[test]
fn named_deployer() {
    let mut entry = book::OutcomeEntry::default();
    assert_eq!(to_vec(&wire(&entry)).unwrap(), to_vec(&entry).unwrap());
    assert_eq!(
        to_vec_named(&wire(&entry)).unwrap(),
        to_vec_named(&entry).unwrap()
    );
    for (bytes, hex) in [
        ([0; 20], "0x0000000000000000000000000000000000000000"),
        ([255; 20], "0xffffffffffffffffffffffffffffffffffffffff"),
        (
            std::array::from_fn(|i| (i * 13) as u8),
            "0x000d1a2734414e5b6875828f9ca9b6c3d0ddeaf7",
        ),
    ] {
        entry.spec.deployer = Some(book::OutcomeDeployer(bytes));
        let view = wire(&entry);
        let value = [b"\xd9\x2a".as_slice(), hex.as_bytes()].concat();
        assert_eq!(to_vec(&view.spec.deployer).unwrap(), value);
        assert_ne!(to_vec(&entry.spec.deployer).unwrap(), value);
        for named in [false, true] {
            let absent = book::OutcomeEntry::default();
            let encode = |e: &book::OutcomeEntry| {
                if named {
                    to_vec_named(&wire(e)).unwrap()
                } else {
                    to_vec(&wire(e)).unwrap()
                }
            };
            let mut expected = encode(&absent);
            let at = expected.iter().position(|b| *b == 0xc0).unwrap();
            if named {
                assert_eq!(&expected[at - 2..at], b"\xa1D");
            }
            expected.splice(at..=at, value.iter().copied());
            assert_eq!(encode(&entry), expected);
        }
    }
}
