use node115_owned_db_open::{resources::RetainedOptions, retention::EvmCacheOwners};
use std::io::{self, BufRead};
use std::sync::Arc;
struct Handle(u32);
type Record = RetainedOptions<Handle, Handle>;
fn main() {
    println!(
        "layout {} {} {} {}",
        std::mem::size_of::<Record>(),
        std::mem::offset_of!(Record, block),
        std::mem::offset_of!(Record, environment),
        std::mem::offset_of!(Record, primary_cache)
    );
    let frame = EvmCacheOwners::new(Handle(1));
    let kept = frame.retain_for_open();
    let cache = kept[0].block.as_ref().unwrap().as_ref().unwrap();
    assert!(std::ptr::eq(frame.cache(), &**cache));
    print!("evm {} {} ", kept.len(), Arc::strong_count(cache));
    drop(frame);
    println!("{}", Arc::strong_count(cache));
    for line in io::stdin().lock().lines() {
        let owners: Vec<_> = (1..=3).map(|id| Arc::new(Handle(id))).collect();
        let get = |n: usize| {
            if n == 0 {
                None
            } else {
                Some(Arc::clone(&owners[n - 1]))
            }
        };
        let values: Vec<usize> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let input: Vec<Record> = values
            .chunks_exact(4)
            .map(|x| Record {
                environment: get(x[2]),
                primary_cache: get(x[3]),
                block: (x[0] != 0).then(|| get(x[1])),
            })
            .collect();
        let retained = input[0].retain_for_open(&input[1..]);
        drop(input);
        let id = |x: &Option<Arc<Handle>>| x.as_ref().map_or(0, |h| h.0);
        for record in &retained {
            let block = record.block.as_ref();
            print!(
                "{}{}{}{} ",
                u8::from(block.is_some()),
                block.map_or(0, id),
                id(&record.environment),
                id(&record.primary_cache)
            );
        }
        println!(
            "counts {:?}",
            owners.iter().map(Arc::strong_count).collect::<Vec<_>>()
        );
        drop(retained);
        assert!(owners.iter().all(|o| Arc::strong_count(o) == 1));
    }
}
