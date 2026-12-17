use node115_owned_db_open::{
    family::{FamilyDescriptor, OpenFailure, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    io::{self, BufRead},
    sync::Arc,
};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|s| s.parse::<usize>().unwrap());
        let [n, default, db, err, missing, len] = std::array::from_fn(|_| f.next().unwrap());
        let owner = Arc::new(());
        let record = || RetainedOptions::<(), ()> {
            environment: Some(owner.clone()),
            primary_cache: None,
            block: None,
        };
        let descriptors = (0..n)
            .map(|i| FamilyDescriptor {
                retained: record(),
                native: i + 100,
                name: if default == 1 && i == 0 {
                    "default".into()
                } else {
                    format!("k{}", i % 5)
                },
            })
            .collect();
        let prepared = PreparedFamilies::prepare(&record(), descriptors, || Some(900));
        let mut path: Vec<_> = (0..len).map(|i| 255 - (i % 255) as u8).collect();
        let native = if err == 1 { Err(77) } else { Ok(db) };
        let result = prepared.open_database(
            &path,
            || {
                print!("P ");
                native
            },
            |_, _, _, slots| {
                print!("N ");
                for (i, s) in slots.iter_mut().enumerate() {
                    if i != missing {
                        *s = i + 1;
                    }
                }
                native
            },
            |opt| print!("{opt}/{} ", Arc::strong_count(&owner)),
        );
        path.fill(0);
        match result {
            Err(OpenFailure::Native(e)) => print!("error {e}"),
            Err(OpenFailure::MissingHandle(s)) => print!("{s}"),
            Err(OpenFailure::NullDatabase(s)) => print!("{s}"),
            Ok(o) => {
                print!(
                    "{} {} {} ",
                    o.database,
                    o.retained.len(),
                    Arc::strong_count(&owner)
                );
                for b in o.path {
                    print!("{b:02x}");
                }
                for (k, v) in o.families {
                    print!(" {k}={v}");
                }
            }
        }
        assert_eq!(Arc::strong_count(&owner), 1);
        println!();
    }
}
