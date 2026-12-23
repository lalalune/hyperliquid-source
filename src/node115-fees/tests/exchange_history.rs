use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::daily_lanes::DailyVolumes;
use node115_fees::rate_selection_triplets::PackedNaiveDate;
use node115_fees::selection::{DateOverflow, exchange_volume_from_history};

#[test]
fn daily_exchange_driver_matches_interpreted_windows() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/exchange-history/cases.txt"
    );
    for line in cases.lines().filter(|line| !line.starts_with('#')) {
        let mut fields = line.split_whitespace();
        let name = fields.next().unwrap();
        let today = PackedNaiveDate(fields.next().unwrap().parse().unwrap());
        let mode = fields.next().unwrap().parse().unwrap();
        let double = fields.next().unwrap() == "1";
        let expected = match fields.next().unwrap() {
            "date" => Err(DateOverflow),
            n => Ok(n.parse().unwrap()),
        };
        let count = fields.next().unwrap().parse().unwrap();
        let venues: Vec<_> = fields
            .map(|field| {
                let mut parts = field.split(':');
                let word: u64 = parts.next().unwrap().parse().unwrap();
                let kind = parts.next().unwrap();
                let rows = parts.next().unwrap().split_terminator(',').map(|row| {
                    let mut v = row.split('/');
                    let day = v.next().unwrap().parse::<i32>().unwrap();
                    let maker = v.next().unwrap().parse().unwrap();
                    let taker = v.next().unwrap().parse().unwrap();
                    (day, (maker, taker))
                });
                let history = match kind {
                    "R" => DailyVolumes::Ring(rows.collect()),
                    "T" => DailyVolumes::Tree(rows.collect()),
                    _ => panic!("{kind}"),
                };
                (word, history)
            })
            .collect();
        let mut sink = RecordingOverflowSink::default();
        let result = exchange_volume_from_history(
            today,
            &venues[0].1,
            double,
            mode,
            venues[1..].iter().map(|(word, rows)| (*word, rows)),
            &mut sink,
        );
        assert_eq!(result, expected, "{name}");
        assert_eq!(
            sink.events,
            vec![OverflowKind::UnsignedAdd; count],
            "{name}"
        );
    }
}
