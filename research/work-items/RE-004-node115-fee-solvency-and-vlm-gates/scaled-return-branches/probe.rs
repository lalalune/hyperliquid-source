use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::{
    RawVlm, ScaledVlm, UserVolumeTotals, check_combined_subaccount_volume_gate as combined,
    check_schedule_cancel_volume_gate as cancel, fold_user_volumes,
};

fn main() {
    for line in std::io::stdin().lines().map_while(Result::ok) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let number = |i: usize| fields[i].parse::<u64>().unwrap();
        let mut sink = RecordingOverflowSink::default();
        let spot = UserVolumeTotals {
            scaled: ScaledVlm(number(1)),
            raw: RawVlm(number(2)),
        };
        let totals = fold_user_volumes(&[], spot, &mut sink);
        #[cfg(before)]
        let (a, b) = (cancel(totals.raw), {
            // Interpret the old true result as passing the documented minimum.
            combined(totals.raw, &[RawVlm(number(3))], &mut sink)
                .then_some(())
                .ok_or(0x119)
        });
        #[cfg(not(before))]
        let (a, b) = (
            cancel(totals.scaled),
            combined(totals.scaled, &[ScaledVlm(number(3))], &mut sink),
        );
        let payload = a.map_or_else(|x| format!("{:016x}", x.to_bits()), |_| "ok".into());
        let tag = b.map_or_else(|x| format!("{x:#x}"), |_| "ok".into());
        let actual = format!("{payload} {tag} {}", sink.events.len());
        println!(
            "{} => {} {}",
            line,
            actual,
            if actual == fields[4..].join(" ") {
                "PASS"
            } else {
                "FAIL"
            }
        );
    }
}
