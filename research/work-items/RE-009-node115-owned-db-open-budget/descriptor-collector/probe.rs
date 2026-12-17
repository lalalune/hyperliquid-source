use node115_owned_db_open::{family::FamilyDescriptor, resources::RetainedOptions};
use std::{
    mem::{offset_of, size_of},
    sync::Arc,
};
type R = RetainedOptions<usize, usize>;
type F = FamilyDescriptor<usize, usize, usize>;
fn record(id: usize, block: bool) -> R {
    R {
        environment: Some(Arc::new(id)),
        primary_cache: None,
        block: block.then_some(None),
    }
}
#[inline(never)]
fn gather<I: Iterator<Item = R>>(it: I) -> Vec<R> {
    it.collect()
}
fn main() {
    println!(
        "layout {} {} {} {} {}",
        size_of::<R>(),
        size_of::<F>(),
        offset_of!(F, retained),
        offset_of!(F, native),
        offset_of!(F, name)
    );
    for count in [0, 1, 2, 3, 7, 8, 31, 32, 127] {
        let families: Vec<_> = (1..=count)
            .map(|id| F {
                retained: record(id, id % 2 == 1),
                native: id,
                name: id.to_string(),
            })
            .collect();
        for block in [false, true] {
            for front in 0..=count + 2 {
                for back in [0, 1, count, count + 1] {
                    let mut it = record(0, block).into_family_records(&families);
                    for _ in 0..front {
                        it.next();
                    }
                    for _ in 0..back {
                        it.next_back();
                    }
                    let hint = it.size_hint();
                    let v = gather(it);
                    assert_eq!(hint, (v.len(), Some(v.len())));
                    print!(
                        "{} {} {} {} {} {}",
                        count,
                        block as u8,
                        front,
                        back,
                        v.capacity(),
                        v.len()
                    );
                    for item in v {
                        print!(" {}", item.environment.unwrap());
                    }
                    println!();
                }
            }
        }
    }
}
