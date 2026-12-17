use referral::{
    index::{
        insert::{
            modify_with_buffers,
            threshold::{modify_with_trees, TreeStorage},
            ModifyOutcome::*,
        },
        vacant::Copies,
    },
    volume::SnapshotError,
    Status,
};
use std::collections::BTreeMap;
fn pair(i: u64) -> ([u8; 20], String) {
    let mut u = [0; 20];
    u[12..].copy_from_slice(&(i * 157 % 2111).to_be_bytes());
    (u, format!("p{:04}", i * 827 % 2111))
}
fn main() {
    let mut m = BTreeMap::new();
    let mut h = [0; 312];
    h[256] = 8;
    h[288] = 8;
    for i in 0..2000u64 {
        let (user, code) = pair(i);
        let copies = Copies {
            key: 100000 + 32 * i,
            value: 100016 + 32 * i,
        };
        let q = 0xf123456700000000 + i;
        if i < 64 {
            assert_eq!(
                modify_with_buffers(&mut h, user, &code, q, &mut m, copies, [Some(16), Some(24)]),
                Ok(Complete(Status::Accepted))
            );
            continue;
        }
        let storage = TreeStorage {
            address: core::array::from_fn(|j| 20000 + 16 * i + j as u64),
            code: core::array::from_fn(|j| 20008 + 16 * i + j as u64),
            split: [Some(500 + 2 * i), Some(501 + 2 * i)],
            copies,
        };
        let prior = [h[264], h[296]];
        if i % 100 == 0 || i == 64 {
            let before = (h, m.clone());
            assert_eq!(
                modify_with_trees(&mut h, pair(0).0, &code, q, &mut m, storage),
                Ok(ExistingReferrer)
            );
            assert_eq!(
                modify_with_trees(&mut [], user, &"x".repeat(101), q, &mut m, storage),
                Ok(Complete(Status::CodeTooLong))
            );
            let mut invalid = storage;
            invalid.copies.key = 100000;
            assert_eq!(
                modify_with_trees(&mut h, user, &code, q, &mut m, invalid),
                Err(SnapshotError::InvalidLayout)
            );
            assert_eq!((h, m.clone()), before);
            assert_eq!(
                modify_with_trees(&mut h, user, &pair(0).1, q, &mut m, storage),
                Ok(Complete(Status::CodeTaken))
            );
            if i == 64 {
                assert_eq!(h[255], 128);
                assert_eq!(&h[280..], &before.0[280..]);
                assert!(!m.contains_key(&16));
                assert_eq!(m[&24], before.1[&24]);
            } else {
                assert_eq!((h, m.clone()), before);
            }
        }
        assert_eq!(
            modify_with_trees(&mut h, user, &code, q, &mut m, storage),
            Ok(Complete(Status::Accepted))
        );
        if i == 64 || (i + 1) % 100 == 0 || [h[264], h[296]] != prior {
            print!("{} ", i + 1);
            for b in &h[248..] {
                print!("{b:02x}");
            }
            for (id, v) in &m {
                print!(" {id}=");
                for b in v {
                    print!("{b:02x}");
                }
            }
            println!();
        }
    }
}
