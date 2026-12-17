#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::{collections::BTreeMap, mem::ManuallyDrop};
type Row = (&'static str, f64);
type Tree = BTreeMap<&'static str, f64>;
const TREE_TAG: usize = 1 << 63;
const ABSENT: usize = TREE_TAG + 1;
#[repr(C)]
// Private ownership invariant. The tag selects the sole live union field.
// A compact allocation comes from Vec<Row>, with len <= capacity and
// initialized rows starting at head modulo capacity. Rows are Copy.
// The tree has one owner. Absent has no allocation and no payload access.
struct Limits {
    tag: usize,
    payload: Storage,
}
#[repr(C)]
union Storage {
    tree: ManuallyDrop<Tree>,
    small: (*mut Row, usize, usize),
}
impl Drop for Limits {
    fn drop(&mut self) {
        unsafe {
            if self.tag == ABSENT {
                return;
            }
            if self.tag == TREE_TAG {
                ManuallyDrop::drop(&mut self.payload.tree)
            } else {
                drop(Vec::from_raw_parts(self.payload.small.0, 0, self.tag))
            }
        }
    }
}
impl Limits {
    fn find(&self, key: &str) -> Option<f64> {
        unsafe {
            match self.tag {
                TREE_TAG => self.payload.tree.get(key).copied(),
                ABSENT => None,
                cap => {
                    let (ptr, head, len) = self.payload.small;
                    (0..len)
                        .map(|i| *ptr.add((head + i) % cap))
                        .find(|x| x.0 == key)
                        .map(|x| x.1)
                }
            }
        }
    }
}
pub struct Policy {
    primary: Limits,
    secondary: Limits,
    name: String,
    write: bool,
}
#[repr(C)]
pub struct Sample {
    secondary: Option<f64>,
    opaque: [std::mem::MaybeUninit<u8>; 588],
    scaled: bool,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn observe(mode: usize, path: &str, primary: f64) -> Sample;
}
impl Policy {
    #[inline(always)]
    fn compute(&self, action: String) -> Sample {
        let mode = if self.write { "write" } else { "read" };
        let key = format!("compute_{mode}/{action}");
        let find = |map: &Limits| map.find(&key);
        let primary = find(&self.primary).unwrap_or(0.02);
        let secondary = find(&self.secondary).unwrap_or(if self.write { 0.25 } else { 0.5 });
        let path = format!("profiled_rw_lock/{}/{key}", self.name);
        let mut result = unsafe { observe(0, &path, primary) };
        result.secondary = Some(secondary);
        result.scaled = true;
        result
    }
}
pub fn factory(policy: Policy) -> Box<dyn Fn(String) -> Sample> {
    Box::new(move |action| policy.compute(action))
}
#[unsafe(no_mangle)]
static RELEASE: unsafe fn(*mut Limits) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static POLICY: unsafe fn(*mut Policy) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static TREE: unsafe fn(*mut std::collections::BTreeMap<&'static str, f64>) =
    std::ptr::drop_in_place;
const _: () = assert!(std::mem::offset_of!(Policy, name) == 0);
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Policy>() == 96);
    assert!(offset_of!(Policy, primary) == 24 && offset_of!(Policy, secondary) == 56);
    assert!(offset_of!(Policy, write) == 88);
    assert!(size_of::<Row>() == 24 && size_of::<Sample>() == 608);
    assert!(offset_of!(Sample, scaled) == 604);
};
#[cfg(test)]
thread_local! {
    static LAST:std::cell::RefCell<Option<(String,f64)>>=const {std::cell::RefCell::new(None)};
}
#[cfg(test)]
unsafe fn observe(mode: usize, path: &str, primary: f64) -> Sample {
    assert_eq!(mode, 0);
    LAST.set(Some((path.into(), primary)));
    Sample {
        secondary: None,
        opaque: [std::mem::MaybeUninit::uninit(); 588],
        scaled: false,
    }
}
#[cfg(test)]
fn limit(kind: u8, value: f64) -> Limits {
    let key = "compute_write/spawn_slow_abci_driver_apply_block";
    match kind {
        0 => Limits {
            tag: ABSENT,
            payload: Storage {
                small: (std::ptr::null_mut(), 0, 0),
            },
        },
        1 | 2 => {
            let mut rows: Vec<Row> = Vec::new();
            if kind == 2 {
                // Physical order deliberately puts the lookup before the head.
                rows.reserve_exact(2);
                rows.resize(rows.capacity(), ("a", 1.));
                rows[0] = (key, value);
            }
            let (ptr, len, cap) = rows.into_raw_parts();
            let head = len.saturating_sub(1);
            Limits {
                tag: cap,
                payload: Storage {
                    small: (ptr, head, len.min(2)),
                },
            }
        }
        _ => Limits {
            tag: TREE_TAG,
            payload: Storage {
                tree: ManuallyDrop::new(Tree::from([(key, value)])),
            },
        },
    }
}
#[test]
fn release_paths() {
    for a in 0..4 {
        for b in 0..4 {
            for write in [true, false] {
                let f = factory(Policy {
                    name: "lock".into(),
                    primary: limit(a, 0.05),
                    secondary: limit(b, 0.35),
                    write,
                });
                let miss = f("other".into());
                assert_eq!(miss.secondary, Some(if write { 0.25 } else { 0.5 }));
                assert_eq!(LAST.take().unwrap().1, 0.02);
                let once: Box<dyn FnOnce(String) -> Sample> = f;
                let o = once("spawn_slow_abci_driver_apply_block".into());
                assert!(o.scaled);
                let mode = if write { "write" } else { "read" };
                assert_eq!(
                    LAST.take().unwrap(),
                    (
                        format!(
                            "profiled_rw_lock/lock/compute_{mode}/spawn_slow_abci_driver_apply_block"
                        ),
                        if write && a >= 2 { 0.05 } else { 0.02 }
                    )
                );
                assert_eq!(
                    o.secondary,
                    Some(if !write {
                        0.5
                    } else if b >= 2 {
                        0.35
                    } else {
                        0.25
                    })
                );
            }
        }
    }
}
