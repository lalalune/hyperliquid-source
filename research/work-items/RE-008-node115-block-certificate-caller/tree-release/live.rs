// Only synthetic Rust allocations in this process are observed.
use node115_certificate_caller::RetainedRow;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;

struct Recorder;
#[global_allocator]
static RECORD: Recorder = Recorder;
static LOG: Mutex<Option<Vec<(u64, usize)>>> = Mutex::new(None);
fn record(p: *mut u8, l: Layout) {
    if let Some(log) = LOG.lock().unwrap().as_mut() {
        if log.len() == log.capacity() {
            std::process::abort()
        }
        log.push((p.expose_provenance() as u64, l.size()));
    }
}
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        record(p, l);
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        record(p, l);
        System.dealloc(p, l)
    }
}
fn trace<T>(f: impl FnOnce() -> T) -> (T, Vec<(u64, usize)>) {
    *LOG.lock().unwrap() = Some(Vec::with_capacity(4096));
    let result = f();
    let log = LOG.lock().unwrap().take().unwrap();
    (result, log)
}
fn put(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes())
}

fn run<V>(keys: &[[u8; 20]], value: impl Fn() -> V, timeout: bool, empty: bool) -> usize {
    let (mut map, allocs) = trace(|| {
        let mut map = BTreeMap::new();
        for k in keys {
            assert!(map.insert(*k, value()).is_none());
        }
        map
    });
    if empty {
        assert!(map.pop_first().is_some());
    }
    let (offset, parent_at, leaf) = if timeout {
        (152, 0x370, 0x458)
    } else {
        (48, 0, 0x400)
    };
    let mut image = [0; 872];
    put(&mut image, 392, 1 << 63);
    put(&mut image, 184, (1 << 63) + 1);
    put(&mut image, offset - 8, 1 << 63);
    put(&mut image, offset + 16, map.len() as u64);
    let mut nodes = BTreeMap::new();
    let mut root = 0;
    // rustc 1.95.0 x86_64 only. Insertion-only maps (or pop on a
    // singleton) retain every node. Copy only initialized metadata:
    // parent, non-root index, length, and live internal child pointers.
    for &(id, size) in &allocs {
        assert!(size == leaf || size == leaf + 96);
        let p = std::ptr::with_exposed_provenance::<u8>(id as usize);
        let read = |i: usize| unsafe { p.add(i).cast::<u64>().read_unaligned() };
        let short = |i: usize| unsafe { p.add(i).cast::<u16>().read_unaligned() };
        let mut n = vec![0; size];
        let parent = read(parent_at);
        put(&mut n, parent_at, parent);
        if parent == 0 {
            assert_eq!(root, 0);
            root = id;
        } else {
            n[leaf - 4..leaf - 2].copy_from_slice(&short(leaf - 4).to_le_bytes());
        }
        let len = short(leaf - 2);
        assert!(len <= 11);
        n[leaf - 2..leaf].copy_from_slice(&len.to_le_bytes());
        if size != leaf {
            for i in 0..=usize::from(len) {
                put(&mut n, leaf + 8 * i, read(leaf + 8 * i));
            }
        }
        assert!(nodes.insert(id, n).is_none());
    }
    let mut height = 0;
    let mut left = root;
    while left != 0 && nodes[&left].len() > leaf {
        left = u64::from_le_bytes(nodes[&left][leaf..leaf + 8].try_into().unwrap());
        height += 1;
        assert!(height < 16);
    }
    put(&mut image, offset, root);
    put(&mut image, offset + 8, height);
    let (_, actual) = trace(|| drop(map));
    let views = nodes.iter().map(|(&id, n)| (id, n.as_slice())).collect();
    let project = |owner: &[u8; 872]| {
        RetainedRow {
            owner,
            descriptor: &[0; 50],
        }
        .block_storage(&views)
    };
    assert_eq!(project(&image).as_ref(), Some(&actual));
    image[offset + 16] ^= 1;
    assert_eq!(project(&image), None);
    actual.len()
}
fn main() {
    let mut cases = 0;
    let mut pages = 0;
    for n in [0u32, 1, 2, 10, 11, 12, 13, 23, 64, 77, 127, 512, 1024, 4096] {
        for mode in 0..3 {
            let mut keys: Vec<_> = (0..n)
                .map(|i| {
                    let mut k = [0; 20];
                    let x = if mode == 2 {
                        i.wrapping_mul(2654435761)
                    } else {
                        i
                    };
                    k[..4].copy_from_slice(&x.to_be_bytes());
                    k
                })
                .collect();
            if mode == 1 {
                keys.reverse()
            }
            for empty in [false, true] {
                if empty && n != 1 {
                    continue;
                }
                pages += run(&keys, || Signature([0; 8], 0), false, empty);
                pages += run(&keys, || (0u64, Signature([0; 8], 0)), true, empty);
                cases += 2;
            }
        }
    }
    println!(
        "{cases} maps, {pages} ordered page frees matched and {cases} count mutations rejected"
    );
}
