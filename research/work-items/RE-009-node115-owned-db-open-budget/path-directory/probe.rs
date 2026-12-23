use db::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{cell::Cell, sync::Arc};

fn main() {
    let mut cases = 0;
    for row in std::io::stdin().lines() {
        let row = row.unwrap();
        let mut fields = row.split('|');
        let decode = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let path = decode(fields.next().unwrap());
        let action = fields.next().unwrap();
        let expected = decode(fields.next().unwrap());
        for n in [0, 1, 2, 7, 16, 65] {
            let owner = Arc::new(());
            let record = || RetainedOptions::<(), ()> {
                environment: Some(owner.clone()),
                primary_cache: None,
                block: None,
            };
            let base = record();
            let input = (1..=n)
                .map(|native| FamilyDescriptor {
                    retained: record(),
                    native,
                    name: format!("cf{native}"),
                })
                .collect();
            let dir = Cell::new(false);
            let default = Cell::new(false);
            let mut released = Vec::new();
            let out = PreparedFamilies::prepare_at(
                &base,
                input,
                &path,
                |bytes, mode, recursive| {
                    assert_eq!(bytes, path);
                    assert_eq!((mode, recursive), (511, true));
                    assert_eq!(Arc::strong_count(&owner), 3 + 2 * n);
                    assert!(!dir.replace(true));
                    if action == "directory" {
                        Err("synthetic".into())
                    } else {
                        Ok(())
                    }
                },
                || {
                    assert!(dir.get());
                    assert!(!default.replace(true));
                    Some(n + 1)
                },
                |word| released.push((word, Arc::strong_count(&owner))),
            );
            assert_eq!(dir.get(), action != "nul");
            assert_eq!(default.get(), n != 0 && action == "open");
            match out {
                Err(error) => {
                    assert_ne!(action, "open");
                    assert_eq!(error.as_bytes(), expected);
                    assert_eq!(
                        released,
                        (1..=n).map(|i| (i, 3 + n - i)).collect::<Vec<_>>()
                    );
                }
                Ok((name, prepared)) => {
                    assert_eq!(action, "open");
                    assert!(released.is_empty());
                    let check = || assert_eq!(name.as_bytes_with_nul(), expected);
                    let db = prepared
                        .open_database(
                            &path,
                            || {
                                assert_eq!(n, 0);
                                check();
                                Ok::<_, ()>(1)
                            },
                            |count, _, _, handles| {
                                assert_ne!(n, 0);
                                assert_eq!(count as usize, n + 1);
                                check();
                                handles.fill(2);
                                Ok(1)
                            },
                            |word| released.push((word, Arc::strong_count(&owner))),
                        )
                        .unwrap();
                    assert_eq!(db.path, path);
                    assert_eq!(db.retained.len(), n + 1);
                    assert_eq!(released.len(), if n == 0 { 0 } else { n + 1 });
                }
            }
            assert_eq!(Arc::strong_count(&owner), 2);
            cases += 1;
        }
    }
    println!("{cases} path/directory traces passed");
}
