use node115_owned_db_open::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    io::{self, BufRead},
    sync::Arc,
};
type R = RetainedOptions<usize, usize>;
type F = FamilyDescriptor<usize, usize, usize>;
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (spare, names) = line.split_once(' ').unwrap();
        let spare: usize = spare.parse().unwrap();
        let names: Vec<_> = names
            .split_whitespace()
            .map(|h| {
                let b: Vec<_> = (1..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                    .collect();
                String::from_utf8(b).unwrap()
            })
            .collect();
        let mut input = Vec::with_capacity(names.len() + spare);
        let record = |id| R {
            environment: Some(Arc::new(id)),
            primary_cache: None,
            block: Some(None),
        };
        for (i, name) in names.iter().enumerate() {
            input.push(F {
                retained: record(i + 1),
                native: i + 1,
                name: name.clone(),
            });
        }
        let base = record(0);
        let mut calls = 0;
        let prepared = PreparedFamilies::prepare(&base, input, || {
            calls += 1;
            assert_eq!(Arc::strong_count(base.environment.as_ref().unwrap()), 2);
            Some(0)
        });
        let ds = prepared.descriptors;
        for (i, d) in ds.iter().enumerate() {
            if i < names.len() {
                assert_eq!((&d.name, d.native), (&names[i], i + 1));
                assert!(Arc::ptr_eq(
                    d.retained.environment.as_ref().unwrap(),
                    prepared.retained[i + 1].environment.as_ref().unwrap()
                ));
            } else {
                assert!(
                    d.retained.environment.is_none()
                        && d.retained.primary_cache.is_none()
                        && d.retained.block.is_none()
                );
                assert_eq!(d.native, 0);
            }
        }
        print!(
            "{} {} {} {}",
            calls,
            ds.len(),
            ds.capacity(),
            prepared.retained.len()
        );
        for d in &ds[names.len()..] {
            print!(" ");
            for b in d.name.bytes() {
                print!("{b:02x}");
            }
        }
        println!();
        drop(ds);
        drop(base);
        for (i, r) in prepared.retained.into_iter().enumerate() {
            assert_eq!(Arc::try_unwrap(r.environment.unwrap()).unwrap(), i);
        }
    }
}
