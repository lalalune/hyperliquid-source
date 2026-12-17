#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use node115_base::time::NaiveDateTime;
use parking_lot::Mutex;
use std::{collections::BTreeMap, mem::MaybeUninit, net::IpAddr, sync::Arc};
use tokio::sync::Semaphore;
type S = Arc<Semaphore>;
type Row = (IpAddr, S);
#[repr(C)]
// Private invariant: storage.len() records the head. Exactly count slots
// starting there modulo capacity contain live rows, with count <= capacity.
struct Ring {
    storage: Vec<MaybeUninit<Row>>,
    count: usize,
}
impl Drop for Ring {
    #[inline(never)]
    fn drop(&mut self) {
        let head = self.storage.len();
        let count = std::mem::take(&mut self.count);
        let n = count.min(self.storage.capacity() - head);
        let p = self.storage.as_mut_ptr().cast::<Row>();
        // Both runs lie in the allocation and are disjoint. The guard owns
        // the wrapped prefix even if destruction of the suffix unwinds.
        unsafe {
            let tail = std::ptr::slice_from_raw_parts_mut(p, count - n);
            struct Rest(*mut [Row]);
            impl Drop for Rest {
                fn drop(&mut self) {
                    unsafe { std::ptr::drop_in_place(self.0) }
                }
            }
            let _rest = Rest(tail);
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(p.add(head), n));
        }
    }
}
enum Map {
    Small(Ring),
    Large(BTreeMap<IpAddr, S>),
}
#[repr(C)]
struct Registry {
    map: Map,
    limit: usize,
    interval: f64,
    last: Option<NaiveDateTime>,
}
#[unsafe(no_mangle)]
static RAW: unsafe fn(*mut Registry) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static GUARDED: unsafe fn(*mut Mutex<Registry>) = std::ptr::drop_in_place;
const _: () = assert!(size_of::<Mutex<Registry>>() == 72);
#[unsafe(no_mangle)]
static TREE: unsafe fn(*mut BTreeMap<IpAddr, S>) = std::ptr::drop_in_place;

const _: () = {
    assert!(size_of::<Registry>() == 64);
    assert!(size_of::<Row>() == 32);
    assert!(size_of::<Map>() == 32);
};

#[cfg(test)]
mod tests {
    use super::*;
    fn release(map: Map, locked: bool) {
        let state = Registry {
            map,
            limit: 1,
            interval: 60.,
            last: None,
        };
        if locked {
            drop(Mutex::new(state))
        } else {
            drop(state)
        }
    }
    #[test]
    fn ring_boundaries() {
        for locked in [false, true] {
            for cap in [0, 1, 2, 7, 64] {
                for head in 0..cap.max(1) {
                    for count in 0..=cap {
                        let sem = Arc::new(Semaphore::new(1));
                        let mut storage = Vec::with_capacity(cap);
                        storage.resize_with(head, MaybeUninit::uninit);
                        for j in 0..count {
                            let row = (IpAddr::from([127, 0, 0, j as u8]), sem.clone());
                            // Unique positions because count <= capacity. The prefix
                            // stores MaybeUninit, so writing over a hole drops no row.
                            unsafe {
                                storage
                                    .as_mut_ptr()
                                    .add((j + head) % cap)
                                    .write(MaybeUninit::new(row));
                            }
                        }
                        assert_eq!(Arc::strong_count(&sem), count + 1);
                        release(Map::Small(Ring { storage, count }), locked);
                        assert_eq!(Arc::strong_count(&sem), 1);
                    }
                }
            }
        }
    }
    #[test]
    fn tree_thresholds() {
        for locked in [false, true] {
            for n in [0, 1, 31, 32, 64, 65, 255] {
                let sem = Arc::new(Semaphore::new(1));
                let tree = (0..n)
                    .map(|j| (IpAddr::from([127, 0, 0, j]), sem.clone()))
                    .collect();
                assert_eq!(Arc::strong_count(&sem), usize::from(n) + 1);
                release(Map::Large(tree), locked);
                assert_eq!(Arc::strong_count(&sem), 1);
            }
        }
    }
}
