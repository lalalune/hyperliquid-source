// Offline examples of our model's wire behaviour, never input from a live node.
use super::*;
use rmp_serde::{from_slice, to_vec, to_vec_named};
use serde_json::{json, Value};
use std::mem::{offset_of, size_of};

#[test]
fn field_addresses() {
    macro_rules! layout {
        ($ty:ty, $size:expr, $($name:ident=$offset:expr),+) => {{
            assert_eq!(size_of::<$ty>(), $size);
            $(assert_eq!(offset_of!($ty, $name), $offset, stringify!($name));)+
        }};
    }
    layout!(
        PriorityTracker,
        176,
        prp = 0,
        pgp = 64,
        gpa = 136,
        gpc = 160,
        mdb = 168
    );
    layout!(
        PriorityRateDelayParams,
        64,
        b = 0,
        amount = 16,
        d = 32,
        upper = 40,
        r = 48,
        a = 56
    );
    layout!(
        Misc,
        64,
        uts = 0,
        apw = 32,
        mts = 40,
        nts = 48,
        ape = 56,
        tse = 57,
        scri = 58
    );
    layout!(
        BolePool,
        336,
        b = 0,
        r = 0x58,
        u = 0x88,
        bog = 0xa8,
        pmdl = 0xb8,
        pml = 0xc8,
        ubgl = 0xd8,
        ubul = 0xe8,
        uobc = 0xf8,
        pmmt = 0x110,
        pmmu = 0x118,
        pmv = 0x120,
        pma = 0x128,
        p = 0x130,
        n = 0x138,
        mbs = 0x140,
        dp = 0x148,
        du = 0x149,
        o = 0x14a,
        os = 0x14b,
        e = 0x14c,
        bwo = 0x14d
    );
}

#[test]
fn priority_nils_and_present_zero() {
    let mut pt = PriorityTracker {
        gpa: None,
        gpc: GossipPriorityParams { gm: 128 },
        pgp: Paid(vec![], [0; 6]),
        prp: PriorityRateDelayParams {
            d: Duration(1.0),
            upper: Duration(2.0),
            r: 0.25,
            b: None,
            a: false,
            amount: None,
        },
        mdb: Wei(u64::MAX),
    };
    let packed = to_vec(&pt).unwrap();
    assert_eq!(&packed[..7], &[0x95, 0xc0, 0x91, 0xcc, 128, 0x90, 0x96]);
    assert_eq!(
        &packed[packed.len() - 12..],
        &[0xc0, 0xc2, 0xc0, 0xcf, 255, 255, 255, 255, 255, 255, 255, 255]
    );
    pt.gpa = Some(GossipPriorityGasAuctions(Vec::new()));
    pt.prp.b = Some(Duration(0.0));
    pt.prp.a = true;
    pt.prp.amount = Some(Duration(0.5));
    let named = to_vec_named(&pt).unwrap();
    assert_eq!(
        from_slice::<Value>(&named).unwrap(),
        json!({
            "gpa": [], "gpc":{"gm":128}, "pgp":[],
            "prp":{"d":1.0, "D":2.0, "r":0.25, "b":0.0, "a":true, "A":0.5}, "mdb":u64::MAX
        })
    );
}

#[test]
fn misc_markers_and_write_failures() {
    let m = Misc {
        apw: Duration(0.5),
        ape: false,
        tse: true,
        mts: 127,
        nts: 128,
        uts: L1Map::Small(VecDeque::new()),
        scri: true,
    };
    assert_eq!(
        to_vec(&m).unwrap(),
        [0x97, 0xcb, 0x3f, 0xe0, 0, 0, 0, 0, 0, 0, 0xc2, 0xc3, 127, 0xcc, 128, 0x90, 0xc3]
    );
    let named = to_vec_named(&m).unwrap();
    assert_eq!(
        from_slice::<Value>(&named).unwrap(),
        json!({
            "apw":0.5,"ape":false,"tse":true,"mts":127,"nts":128,"uts":[],"scri":true
        })
    );
    for n in 0..=named.len() {
        let mut bytes = vec![0; n];
        assert_eq!(
            rmp_serde::encode::write_named(&mut bytes.as_mut_slice(), &m).is_ok(),
            n == named.len()
        );
        assert_eq!(bytes, &named[..n]);
    }
}

#[test]
fn pool_count_and_signed_boundary() {
    let limits = || BucketLimits {
        n: 2,
        m: NonZeroU64::MIN,
    };
    let blp = BolePool {
        dp: true,
        du: false,
        o: false,
        os: true,
        pmmt: 0,
        pmmu: 128,
        e: true,
        pmv: ScaledVlm(u64::MAX),
        pma: UsdcNtli(i64::MIN),
        r: Reserves {
            p: false,
            t: 0,
            u: L1Map::Large(BTreeMap::new()),
        },
        p: 1.0,
        n: 2.0,
        b: BackstopLiquidator {
            e: None,
            er: vec![],
            _index: [0; 6],
        },
        bog: BucketGuard {
            last_bucket: 5,
            bucket_millis: NonZeroU64::MIN,
        },
        pmdl: limits(),
        pml: limits(),
        uobc: BucketCounter {
            n: 0,
            t: Time(Default::default()),
        },
        ubgl: limits(),
        ubul: limits(),
        bwo: false,
        mbs: UsdcNtl(128),
        u: L1Map::Small(VecDeque::new()),
    };
    let packed = to_vec(&blp).unwrap();
    let named = to_vec_named(&blp).unwrap();
    assert_eq!(&packed[..7], &[0xdc, 0, 22, 0xc3, 0xc2, 0xc2, 0xc3]);
    assert_eq!(&named[..3], &[0xde, 0, 22]);
    let a = from_slice::<Value>(&packed).unwrap();
    let b = from_slice::<Value>(&named).unwrap();
    assert_eq!(a[7], u64::MAX);
    assert_eq!(a[8], i64::MIN);
    for (index, key) in
        "dp du o os pmmt pmmu e pmv pma r p n b bog pmdl pml uobc ubgl ubul bwo mbs u"
            .split_whitespace()
            .enumerate()
    {
        let v = b.get(key).unwrap();
        if !v.is_object() {
            assert_eq!(&a[index], v, "{key}");
        }
    }
}
