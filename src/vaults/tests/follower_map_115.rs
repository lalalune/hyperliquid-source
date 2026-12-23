//! #115 builds each follower map at 0x2da01c0, then looks up every
//! present address and two misses through 0x44acdc0.
use vaults::followers::{FollowerLockup, FollowerMap, NaiveTimestamp};
use vaults::Address;

fn address(id: u16) -> Address {
    let mut key = [0; 20];
    key[0] = (id % 2) as u8;
    key[18..].copy_from_slice(&(id / 2).to_be_bytes());
    key
}

fn ids(s: &str) -> impl Iterator<Item = u16> + '_ {
    s.split(',')
        .filter(|s| *s != "-")
        .map(|s| s.parse().unwrap())
}

#[test]
fn persisted_follower_construction_and_lookup() {
    let records = include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/follower-map/maps.tsv"
    );
    let mut counts = [0; 4];
    for line in records.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let rows: Vec<_> = ids(fields[1])
            .map(|id| {
                let stamp = NaiveTimestamp {
                    nanos: 1_000 + u32::from(id),
                    ..NaiveTimestamp::UNIX_EPOCH
                };
                (
                    address(id),
                    FollowerLockup {
                        lockup_start: stamp,
                    },
                )
            })
            .collect();
        let result = FollowerMap::try_from(rows);
        if fields[3] == "duplicate" {
            assert_eq!(result.unwrap_err().to_string(), "duplicate key", "{line}");
            counts[0] += 1;
            continue;
        }
        let map = result.unwrap();
        let expected_order = ids(fields[4]).map(address);
        match &map {
            FollowerMap::Small(entries) => {
                assert_eq!(fields[3], "deque", "{line}");
                assert!(entries.iter().map(|pair| pair.0).eq(expected_order));
                counts[1] += 1;
            }
            FollowerMap::Large(entries) => {
                assert!(matches!(fields[3], "tree1" | "tree2"), "{line}");
                assert!(entries.keys().copied().eq(expected_order));
                counts[2] += 1;
            }
        }
        let mut expected = fields[5].split(',');
        for id in ids(fields[4]).chain([0, 510]) {
            let expiry = map.lockup_until(&address(id), 20.0);
            let ns = u64::from(expiry.secs) * 1_000_000_000 + u64::from(expiry.nanos);
            assert_eq!(expiry.date_raw, NaiveTimestamp::UNIX_EPOCH.date_raw);
            assert_eq!(ns.to_string(), expected.next().unwrap(), "id={id}");
            counts[3] += 1;
        }
        assert_eq!(expected.next(), None);
    }
    assert_eq!(counts, [6, 20, 4, 848]);
}
