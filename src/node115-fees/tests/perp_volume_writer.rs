//! Offline replay of the #115 perpetual writer at 0x44896f0.
use node115_assets::qtys::{OverflowKind, OverflowSink, RecordingOverflowSink};
use node115_fees::daily_lanes::DailyVolumes;
use node115_fees::fill_settlement::FillQuoteRecord;
use node115_fees::perp_fill::{PerpFillSide, PerpVolume, write_perp_side};
use node115_fees::{
    FeeCell, FeeLedger, FillScaleSource, RawVlm, ScaledVlm, UserVolumeTotals,
    compute_fill_fee_triple_from,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-pair23-A-perp-volume/vectors.tsv");
const DATE: i32 = 20_000;

fn words<const N: usize>(field: &str) -> [u64; N] {
    field
        .split(',')
        .map(|v| v.parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

fn window(a: u64, b: u64) -> DailyVolumes<i32> {
    DailyVolumes::Ring([(DATE - 1, (98, 99)), (DATE, (a, b))].into())
}

fn snapshot(user: &PerpVolume, dex: &DailyVolumes<i32>) -> [u64; 7] {
    let &(maker, taker) = user.days.get(&DATE).unwrap();
    let &(scaled, raw) = dex.get(&DATE).unwrap();
    assert_eq!(user.days.get(&(DATE - 1)), Some(&(98, 99)));
    assert_eq!(dex.get(&(DATE - 1)), Some(&(98, 99)));
    [
        user.totals.scaled.raw(),
        user.totals.raw.raw(),
        maker,
        taker,
        user.third_total,
        scaled,
        raw,
    ]
}

struct StopAt(usize);

impl OverflowSink for StopAt {
    fn report(&mut self, kind: OverflowKind) {
        assert_eq!(kind, OverflowKind::UnsignedAdd);
        if self.0 == 0 {
            std::panic::panic_any("observed report");
        }
        self.0 -= 1;
    }
}

#[test]
fn volume_and_fee_effects_follow_target_order() {
    let builder = std::array::from_fn(|i| 0x90 + i as u8);
    let referrer = [7; 20];
    let mut count = 0;
    let mut interruptions = 0;
    for row in CASES.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<_> = row.split('\t').collect();
        assert_eq!(f.len(), 14);
        let label = f[0];
        let source = match f[1] {
            "0" => FillScaleSource::Main,
            "1" => FillScaleSource::Hip3Fixed,
            _ => panic!("unknown scale source"),
        };
        let side: u8 = f[2].parse().unwrap();
        let who = if side == 1 { [0x16; 20] } else { [6; 20] };
        let [debit, rebate, referral_amount, amount, trial] = words(f[6]);
        let quote = FillQuoteRecord {
            tag: f[4].parse().unwrap(),
            debit,
            rebate,
            referral_amount,
            referrer,
            builder: Some((vec![], amount, builder)),
            trial,
        };
        let fill = PerpFillSide {
            side,
            marker: f[3].parse().unwrap(),
            user: who,
            token: 0,
            date: DATE,
            quote: &quote,
            amounts: compute_fill_fee_triple_from(f[5].parse().unwrap(), 0.75, source),
        };
        let mut ledger = FeeLedger::default();
        ledger.primary_cells.insert(
            (who, 0),
            FeeCell {
                extra_credit: f[7].parse().unwrap(),
                credit: 12,
                primary_paid: 14,
                net_fee: 15,
                protocol_fee: 16,
            },
        );
        let before = words::<7>(f[8]);
        let after = words::<7>(f[12]);
        let init = || {
            let [scaled, raw, maker, taker, third, x, y] = before;
            let user = PerpVolume {
                days: window(maker, taker),
                third_total: third,
                totals: UserVolumeTotals {
                    scaled: ScaledVlm(scaled),
                    raw: RawVlm(raw),
                },
            };
            (user, window(x, y))
        };
        if label == "carry_63" {
            // Every report has identical arguments. Interrupt the sink to inspect
            // the committed prefix, as verify.py observes before each target call.
            for (nth, word) in [0, 1, 3, 4, 5, 6].into_iter().enumerate() {
                let (mut user, mut dex) = init();
                let mut copy = ledger.clone();
                let result = catch_unwind(AssertUnwindSafe(|| {
                    write_perp_side(&mut copy, &mut user, &mut dex, &fill, &mut StopAt(nth))
                }));
                let caught = result.unwrap_err();
                assert_eq!(caught.downcast_ref::<&str>(), Some(&"observed report"));
                let mut expected = before;
                expected[..word].copy_from_slice(&after[..word]);
                assert_eq!(snapshot(&user, &dex), expected, "report {nth}");
                interruptions += 1;
            }
        }

        let (mut user, mut dex) = init();
        let mut sink = RecordingOverflowSink::default();
        let status = match write_perp_side(&mut ledger, &mut user, &mut dex, &fill, &mut sink) {
            Ok(()) => String::from("ok"),
            Err(e) => format!("{e:?}"),
        };
        assert_eq!(status, f[9], "{label}");
        assert_eq!(snapshot(&user, &dex), after, "{label}");
        let [extra_credit, credit, _, primary_paid, net_fee, protocol_fee] = words(f[10]);
        let [reward, builder_fee] = words(f[11]);
        let mut expected = FeeLedger::default();
        expected.primary_cells.insert(
            (who, 0),
            FeeCell {
                extra_credit,
                credit,
                primary_paid,
                net_fee,
                protocol_fee,
            },
        );
        for (dest, credit) in [(referrer, reward), (builder, builder_fee)] {
            if credit != 0 {
                expected.primary_cells.insert(
                    (dest, 0),
                    FeeCell {
                        credit,
                        ..FeeCell::default()
                    },
                );
            }
        }
        if builder_fee != 0 {
            expected.secondary_credits.insert((builder, 0), builder_fee);
        }
        assert_eq!(ledger, expected, "{label}");
        assert_eq!(
            sink.events,
            vec![OverflowKind::UnsignedAdd; f[13].parse().unwrap()],
            "{label}"
        );
        count += 1;
    }
    assert_eq!((count, interruptions), (103, 6));
}
