use super::*;
use std::sync::Mutex;

// Physical offsets come from the independent compact capture table.
#[repr(C)]
#[derive(Default)]
struct Fixture {
    ctx: Context,
    scl: SpotClearinghouse,
    blp: Container<108, 42>,
    cls: Container<101, 3>,
    ftr: FeeTracker,
    ust: Container<104, 9>,
    uac: Container<111, 9>,
    ua_r: Container<107, 4>,
    vlt: Container<112, 4>,
    msc: Container<115, 8>,
    ctr: Leaf<110, [u64; 32]>,
    qus: Container<17, 3>,
    pmu: Leaf<54, u64>,
    pdl: Leaf<34, u8>,
    hcm: Leaf<113, u8>,
    chn: Leaf<105, u8>,
}
impl Fixture {
    fn capture(&self) -> Locus<'_> {
        Locus {
            ctx: &self.ctx,
            cls: &self.cls,
            scl: &self.scl,
            ftr: &self.ftr,
            ust: &self.ust,
            chn: &self.chn,
            pdl: &self.pdl,
            ua_r: &self.ua_r,
            blp: &self.blp,
            qus: &self.qus,
            ctr: &self.ctr,
            uac: &self.uac,
            vlt: &self.vlt,
            hcm: &self.hcm,
            pmu: &self.pmu,
            msc: &self.msc,
        }
    }
}

type Observation = (usize, usize);
#[derive(Default)]
struct Trace {
    visits: Vec<Observation>,
    inits: Vec<Observation>,
    fail_at: usize,
}
static TRACE: Mutex<Trace> = Mutex::new(Trace {
    visits: vec![],
    inits: vec![],
    fail_at: 0,
});

pub(super) fn empty_leaf(tag: usize, ptr: *const ()) -> Node {
    TRACE.lock().unwrap().inits.push((tag, ptr.addr()));
    // A test marker for the selected entry. No leaf encoding is inferred.
    Node::Children((0..tag).map(|_| None).collect())
}

pub(super) fn apply_leaf(tag: usize, ptr: *const (), out: &mut Node) -> Status {
    assert!(matches!(out,Node::Children(v) if v.len()==tag));
    let mut trace = TRACE.lock().unwrap();
    trace.visits.push((tag, ptr.addr()));
    if trace.visits.len() == trace.fail_at {
        Err(Error::Unknown2)
    } else {
        Ok(())
    }
}

fn take() -> Trace {
    std::mem::take(&mut TRACE.lock().unwrap())
}

fn children(group: &str) -> Vec<(usize, &'static str)> {
    include_str!("fields.tsv")
        .lines()
        .skip(1)
        .filter_map(|row| {
            let mut fields = row.split('\t');
            if fields.next().unwrap() != group {
                return None;
            }
            let offset = fields.nth(1).unwrap().trim_start_matches("0x");
            Some((
                usize::from_str_radix(offset, 16).unwrap(),
                fields.next().unwrap(),
            ))
        })
        .collect()
}

fn expected(group: &str, base: usize) -> Vec<Observation> {
    if let Ok(tag) = group.parse() {
        return vec![(tag, base)];
    }
    let mut trace = vec![];
    for (i, (off, name)) in children(group).into_iter().enumerate() {
        let offset = if group == "locus" {
            let row = include_str!("captures.tsv").lines().nth(i + 1).unwrap();
            usize::from_str_radix(row.split('\t').nth(2).unwrap().trim_start_matches("0x"), 16)
                .unwrap()
        } else {
            off
        };
        trace.extend(expected(name, base + offset));
    }
    trace
}

fn check_tree(group: &str, out: &Node) {
    let Node::Children(slots) = out else { panic!() };
    if let Ok(tag) = group.parse::<usize>() {
        assert_eq!(slots.len(), tag);
        assert!(slots.iter().all(Option::is_none));
        return;
    }
    let parts = children(group);
    assert_eq!(parts.len(), slots.len());
    for (slot, (_, child)) in slots.iter().zip(parts) {
        check_tree(child, slot.as_ref().unwrap());
    }
}

fn malformed<T: RootInput<Sink>>(data: &T, size: usize, count: usize) {
    assert_eq!((size_of::<T>(), align_of::<T>()), (size, 8));
    let Node::Children(slots) = data.create() else {
        panic!()
    };
    assert_eq!(slots.len(), count);
    assert!(slots.iter().all(Option::is_none));
    let mut leaf = Node::buffered_leaf(layout::blank());
    assert_eq!(data.visit(&mut leaf), Err(Error::Leaf));
    for n in [0, count - 1, count + 1] {
        let mut bad = Node::Children((0..n).map(|_| None).collect());
        assert_eq!(data.visit(&mut bad), Err(Error::Count));
    }
    let trace = take();
    assert!(trace.inits.is_empty() && trace.visits.is_empty());
}

#[test]
fn typed_capture_visits_and_retries() {
    assert_eq!(size_of::<Option<Node>>(), 24);
    let fixture = Fixture::default();
    let data = fixture.capture();
    malformed(&data, 128, 16);
    malformed(data.ctx, 128, 13);
    malformed(data.scl, 1520, 14);
    malformed(data.ftr, 400, 10);
    malformed(&SpotMeta::default(), 864, 14);
    malformed(&MetaChild::default(), 472, 21);
    let trace = expected("locus", std::ptr::from_ref(&fixture).addr());
    assert_eq!(trace.len(), 83);
    // A one-worker pool makes the failure prefixes observable without a race.
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap()
        .install(|| {
            for k in 1..=trace.len() {
                let mut out = data.create();
                TRACE.lock().unwrap().fail_at = k;
                assert_eq!(data.visit(&mut out), Err(Error::Unknown2));
                let failed = take();
                assert_eq!(failed.visits, trace[..k]);
                assert_eq!(failed.inits, trace[..k]);
                assert_eq!(data.visit(&mut out), Ok(()));
                let retried = take();
                assert_eq!(retried.visits, trace);
                assert_eq!(retried.inits, trace[k..]);
                check_tree("locus", &out);
            }
        });
    // A parallel visit is only constrained by slot identity, not total order.
    rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .unwrap()
        .install(|| {
            let mut sorted = trace.clone();
            sorted.sort_unstable();
            let mut out = data.create();
            for pass in 0..2 {
                assert_eq!(data.visit(&mut out), Ok(()));
                let mut observed = take();
                observed.visits.sort_unstable();
                observed.inits.sort_unstable();
                assert_eq!(observed.visits, sorted);
                if pass == 0 {
                    assert_eq!(observed.inits, sorted);
                } else {
                    assert!(observed.inits.is_empty());
                }
                check_tree("locus", &out);
            }
        });
}
