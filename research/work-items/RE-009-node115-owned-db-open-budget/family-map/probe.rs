use node115_owned_db_open::{
    family::{FamilyCall, FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::io::{self, BufRead};
fn empty() -> RetainedOptions<(), ()> {
    RetainedOptions {
        environment: None,
        primary_cache: None,
        block: None,
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mode, names) = line.split_once(' ').unwrap();
        let descriptors = names
            .split(',')
            .map(|name| FamilyDescriptor {
                retained: empty(),
                native: 42,
                name: name.to_owned(),
            })
            .collect();
        let f = PreparedFamilies::prepare(&empty(), descriptors, || Some(99));
        match f.map_families(|_, _, _, slots| {
            for (i, slot) in slots.iter_mut().enumerate() {
                *slot = usize::MAX - i;
            }
            if mode == "missing" {
                slots[0] = 0;
            }
            Ok::<_, ()>(0)
        }) {
            FamilyCall::Collected { database, handles } => {
                assert_eq!(database, 0);
                for (key, word) in &handles {
                    assert!(
                        key.is_empty()
                            || f.descriptors
                                .iter()
                                .all(|d| d.name.as_ptr() != key.as_ptr())
                    );
                    print!("{key}={word},");
                }
                println!();
            }
            FamilyCall::MissingHandle(_) => println!("missing"),
            _ => unreachable!(),
        }
    }
}
