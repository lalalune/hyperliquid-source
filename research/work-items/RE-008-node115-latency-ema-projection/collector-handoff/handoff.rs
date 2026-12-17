use node115_latency_ema_projection::{line::Rows, Key, Tracker, Trackers};
use std::collections::BTreeSet;
#[repr(C)]
pub struct Owner {
    result: Option<Rows>,
    gap: [u8; 0x148 - std::mem::size_of::<Option<Rows>>()],
    trackers: Trackers,
}
const _: () = assert!(std::mem::offset_of!(Owner, trackers) == 0x148);
#[allow(dead_code)]
mod filter {
    include!("../collector-hits/hits.rs");
    #[inline(never)]
    #[no_mangle]
    pub fn batch(
        (keys, trackers): (std::collections::btree_set::Iter<'_, Key>, &Trackers),
    ) -> super::Rows {
        super::Rows::from_projected(Hits(keys, trackers).collect())
    }
}
#[inline(never)]
#[no_mangle]
pub fn consume(owner: &mut Owner, rows: Rows) -> [u32; 3] {
    owner.result = Some(rows);
    std::hint::black_box([0; 3])
}
#[inline(never)]
#[no_mangle]
pub fn producer(owner: &mut Owner, keys: &BTreeSet<Key>) {
    let rows = filter::batch((keys.iter(), &owner.trackers));
    consume(owner, rows);
}
fn main() {
    let mut owner = Owner {
        result: None,
        gap: [0; 0x148 - std::mem::size_of::<Option<Rows>>()],
        trackers: Trackers::Tree(
            (0..=127u8)
                .map(|k| {
                    (
                        [k * 2; 20],
                        Tracker {
                            prefix: [0; 16],
                            numerator: f64::from(k) * 3.,
                            denominator: match k {
                                0 => -0.,
                                127 => -1.,
                                _ => 2.,
                            },
                            tail: [0; 72],
                        },
                    )
                })
                .collect(),
        ),
    };
    for n in [0, 1, 2, 4, 5, 20, 21, 64, 65, 126, 127] {
        let keys = (0..n)
            .rev()
            .flat_map(|i| [2 * i + 1, 2 * i, 2 * i])
            .chain([255])
            .map(|k| [k; 20])
            .collect();
        producer(&mut owner, &keys);
        let storage = match owner.result.as_ref().unwrap() {
            Rows::Small(q) => {
                assert!(n <= 64);
                assert_eq!((q.len(), q.capacity()), (usize::from(n), usize::from(n)));
                for (i, r) in q.iter().enumerate() {
                    assert_eq!(r.key, [2 * i as u8; 20]);
                    assert_eq!(r.value.to_bits(), (1.5 * i as f64).to_bits());
                }
                "deque"
            }
            Rows::Large(m) => {
                assert!(n > 64);
                assert_eq!(m.len(), usize::from(n));
                for (i, (k, v)) in m.iter().enumerate() {
                    assert_eq!(*k, [2 * i as u8; 20]);
                    assert_eq!(v.to_bits(), (1.5 * i as f64).to_bits());
                }
                "tree"
            }
        };
        println!("requested {} hits {n} storage {storage}", keys.len());
    }
    let bad = [[0; 20], [254; 20]].into();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let failed =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| producer(&mut owner, &bad)));
    std::panic::set_hook(hook);
    assert!(failed.is_err());
    assert!(matches!(owner.result,Some(Rows::Large(ref m)) if m.len()==127));
    println!("late invalid denominator preserved prior 127 rows");
}
