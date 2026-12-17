use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::{
    ScaledVlm,
    solvency::{TagFourFailure, TagFourTables, dex_adjustment},
    vlm::VolumeMap,
};

#[derive(Default)]
struct Reports(usize);
impl OverflowSink for Reports {
    fn report(&mut self, k: OverflowKind) {
        assert_eq!(k, OverflowKind::SignedAdd);
        self.0 += 1;
    }
}

fn empty<const N: usize>() -> VolumeMap<'static, N> {
    VolumeMap {
        header: &[0; 72],
        rows: &[],
        index_storage: &[],
    }
}

#[test]
fn ordered_gate() {
    let tables = TagFourTables {
        batches: empty(),
        perps: &[],
        spot: empty(),
    };
    let mut reports = Reports::default();
    for (base, n, floor, expected) in [
        (1 << 63, 0, 0, Err(TagFourFailure::BaseOutOfRange)),
        (0, 2, 0, Err(TagFourFailure::MinimumAdjustment)),
        (i64::MAX as u64, 1, 1, Ok(())),
    ] {
        let mut reads = 0;
        let rows = [(5, 0.5), (i64::MIN, 1.), (0, 0.)]
            .into_iter()
            .take(if n == 1 { 1 } else { 3 })
            .inspect(|_| reads += 1);
        assert_eq!(
            tables.check_with_dex(
                &[7; 20],
                |_| panic!(),
                |key, _| {
                    assert_eq!(key, &[7; 20]);
                    base
                },
                rows,
                (ScaledVlm(floor), i64::MAX),
                &mut reports
            ),
            expected
        );
        assert_eq!(reads, n);
    }
    assert_eq!(reports.0, 1);
    assert!(
        matches!(tables.check_with_dex(&[0;20], |_|panic!(), |_,_|7, [(-5,0.5)],(ScaledVlm(1),6),&mut reports),Err(TagFourFailure::Rejected(r)) if r.code==0x187)
    );
}

#[test]
fn vectors() {
    let mut reports = Reports::default();
    for a in [
        i64::MIN,
        i64::MIN + 1,
        -9007199254740993,
        -7,
        -1,
        0,
        1,
        7,
        9007199254740993,
        i64::MAX,
    ] {
        for f in [
            0.,
            -0.,
            0.49,
            -0.49,
            1.,
            -1.,
            2.,
            f64::MAX,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            9223372036854774784.,
            -9223372036854774784.,
            9223372036854775808.,
            -9223372036854775808.,
        ] {
            let r = dex_adjustment([(a, f)], &mut reports);
            println!("dex {a} {} {r:?}", f.to_bits());
        }
    }
    assert_eq!(reports.0, 0);
    for n in [99, 100, 101, 104] {
        for sign in [-1, 1] {
            reports.0 = 0;
            let amount = sign * 100000000000000000i64;
            let r = dex_adjustment(
                std::iter::repeat_n((amount, 1.), n).chain([(-amount, 1.)]),
                &mut reports,
            )
            .unwrap();
            println!("sum {n} {sign} {r} {}", reports.0);
        }
    }
}
