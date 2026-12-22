//! Writer-overlap report emitted by the drain at #115 0x4771af3.
use crate::rw_lock::{Delays, WriterDelay, delay_report};
use node115_base::{
    daily_liner::DailyLiner,
    l1_map::{Iter, L1Map},
    time::NaiveDateTime,
};
use serde::{Serialize, Serializer};

impl Serialize for WriterDelay {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        // 0x4771750 reads these names from 0x7e1447, 0x7e1448 and 0x7e144d.
        let mut state = serializer.serialize_struct("ProfiledRwLockStats", 3)?;
        state.serialize_field("n", &self.count)?;
        state.serialize_field("total", &self.total_seconds)?;
        state.serialize_field("max", &self.max_seconds)?;
        state.end()
    }
}

struct DelayReport(L1Map<String, WriterDelay>);

impl Serialize for DelayReport {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let entries = match &self.0 {
            L1Map::Small(rows) => Iter::Small(rows.iter()),
            L1Map::Large(tree) => Iter::Large(tree.iter()),
        };
        serializer.collect_seq(entries.map(|(key, value)| (key.as_str(), value)))
    }
}

fn line(now: NaiveDateTime, drained: Delays) -> (NaiveDateTime, DelayReport) {
    let mut report = L1Map::new();
    for (name, delay) in delay_report(drained) {
        report.insert(name, delay);
    }
    (now, DelayReport(report))
}

/// Write a nonempty snapshot returned by the profiled write path.
/// The caller supplies the observation time and retains the daily stream.
pub fn write_delay_report(writer: &mut DailyLiner, now: NaiveDateTime, drained: Delays) {
    if drained.is_empty() {
        return;
    }
    let line = line(now, drained);
    writer.write_text_line(&now, || serde_json::to_string(&line));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rw_lock::ReadSite;

    #[test]
    fn report_encodes_the_timestamp_and_escaped_sorted_keys() {
        let now =
            NaiveDateTime::parse_from_str("2026-03-01 02:03:04", "%Y-%m-%d %H:%M:%S").unwrap();
        let data = WriterDelay {
            count: 2,
            total_seconds: 1.25,
            max_seconds: 0.75,
        };
        let report = line(
            now,
            Delays::from([
                (ReadSite::Named("z"), WriterDelay::default()),
                (ReadSite::Named("a\n\""), data),
            ]),
        );
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"["2026-03-01T02:03:04",[["a\n\"",{"n":2,"total":1.25,"max":0.75}],["z",{"n":0,"total":0.0,"max":0.0}]]]"#
        );
    }

    #[test]
    fn both_backings_encode_the_same_rows() {
        let rows: Vec<_> = (0..65)
            .map(|n| {
                (
                    format!("reader_{n:02}"),
                    WriterDelay {
                        count: n,
                        ..WriterDelay::default()
                    },
                )
            })
            .collect();
        let small = DelayReport(L1Map::Small(rows.clone().into()));
        let large = DelayReport(L1Map::Large(rows.into_iter().collect()));
        let encoded = serde_json::to_string(&small).unwrap();
        assert_eq!(encoded, serde_json::to_string(&large).unwrap());
        assert_eq!(encoded.matches("\"max\":").count(), 65);
    }
}
