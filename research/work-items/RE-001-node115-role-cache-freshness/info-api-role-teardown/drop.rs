use std::sync::Mutex;

pub struct Holder {
    cache: Mutex<Cache>,
}

#[inline(never)]
pub fn run_all(input: &[u8]) -> usize {
    let h = Holder {
        cache: Mutex::new(Cache::unbounded()),
    };
    let mut m = hashbrown::HashMap::new();
    for &x in input {
        let key = Address([x; 20]);
        let record = Record {
            count: 1,
            clock: [0; 3],
            tag: Tag::A,
            payload: [x; 20],
        };
        put(&mut h.cache.lock().unwrap(), key, record);
        ext0(&mut m, u64::from(x), 0);
    }
    drop(std::hint::black_box(h));
    m.len()
}

#[inline(never)]
