//! Offline linkage experiment. Only the tracker offset and the writer base
//! are constrained here. The sample is harness input, outside that prefix.
use node115_base::{
    daily_liner::DailyLiner,
    latency_ema_projection::{
        Key, Tracker, Trackers, collect,
        line::{Rows, Stamp},
    },
    time::from_unix_millis,
};
use std::{
    collections::{BTreeSet, VecDeque, btree_set},
    fs,
    mem::{offset_of, size_of},
};

const GAP: usize = 0x148 - size_of::<DailyLiner>();
#[repr(C)]
pub struct Owner {
    writer: DailyLiner,
    unknown: [u8; GAP],
    trackers: Trackers,
    sample: (i64, u64),
}
const _: () = assert!(offset_of!(Owner, trackers) == 0x148);
const _: () = assert!(size_of::<Rows>() == 32 && size_of::<Stamp>() == 12);

#[unsafe(no_mangle)]
#[inline(never)]
pub fn build_latency((keys, trackers): (btree_set::Iter<'_, Key>, &Trackers)) -> Rows {
    let rows = collect(keys, |key| trackers.lookup(key))
        .unwrap_or_else(|_| panic!("assertion failed: self.denom > 0."));
    if rows.len() > 64 {
        Rows::Large(rows.into_iter().map(|row| (row.key, row.value)).collect())
    } else {
        let mut queue = VecDeque::from(rows);
        queue.shrink_to_fit();
        Rows::Small(queue)
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn consume_latency(owner: &mut Owner, rows: Rows) -> Stamp {
    let (seconds, nanos) = owner.sample;
    owner.writer.write_collector(rows, seconds, nanos).unwrap()
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn project_latency(owner: &mut Owner, keys: &BTreeSet<Key>) {
    let rows = build_latency((keys.iter(), &owner.trackers));
    consume_latency(owner, rows);
}

fn main() {
    let dir = std::env::args().nth(1).unwrap();
    let open = |name| {
        DailyLiner::open(
            &dir,
            name,
            || from_unix_millis(0).unwrap(),
            || unreachable!(),
        )
    };
    let mut owner = Owner {
        writer: open("linked"),
        unknown: [0; GAP],
        trackers: Trackers::Tree(
            (0..=65)
                .map(|k| {
                    (
                        [k; 20],
                        Tracker {
                            prefix: [0; 16],
                            numerator: 3.,
                            denominator: if k == 65 { -1. } else { 2. },
                            tail: [0; 72],
                        },
                    )
                })
                .collect(),
        ),
        sample: (0, 0),
    };
    let mut model = open("model");
    for count in [0, 1, 64, 65] {
        let keys = (0..count).rev().chain([99]).map(|k| [k; 20]).collect();
        owner.sample = (3600, count as u64);
        project_latency(&mut owner, &keys);
        model
            .collect_latency(&owner.trackers, &keys, || owner.sample)
            .unwrap();
        assert_eq!(model.last_time(), owner.writer.last_time());
    }
    owner.sample = (86400, 0);
    let bad = [[0; 20], [65; 20]].into();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        project_latency(&mut owner, &bad)
    }));
    std::panic::set_hook(hook);
    assert_eq!(
        failure.unwrap_err().downcast_ref::<&str>(),
        Some(&"assertion failed: self.denom > 0.")
    );
    assert!(
        !std::path::Path::new(&dir)
            .join("data/linked/19700102")
            .exists()
    );
    assert_eq!(model.last_time(), owner.writer.last_time());
    owner.writer.flush();
    model.flush();
    let read = |name| fs::read(format!("{dir}/data/{name}/19700101")).unwrap();
    let bytes = read("linked");
    assert_eq!(bytes, read("model"));
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 4);
    println!(
        "0/1/64/65 hits: {} identical bytes; late assertion preserved writer",
        bytes.len()
    );
}
