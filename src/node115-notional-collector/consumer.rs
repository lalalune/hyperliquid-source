//! Caller 0x4474aa2 passes the collector's four-qword rows to 0x3cc5d00.
use super::{Output, Report};

/// Logical surviving prefix at the native representation switch.
#[derive(Debug, PartialEq, Eq)]
pub enum ConsumerRows {
    Flat(Vec<Output>),
    TreeInput(Vec<Output>),
}

impl ConsumerRows {
    /// Consume rows in the order supplied by the native sort. Equal-key runs
    /// retain their last 24-byte payload in that order (0x3cc5dc3, 0x3cc5e22).
    pub fn from_post_sort(mut rows: Vec<Output>) -> Self {
        rows.dedup_by(|next, retained| {
            if next[0] != retained[0] {
                return false;
            }
            *retained = *next;
            true
        });
        if rows.len() <= 64 {
            Self::Flat(rows)
        } else {
            Self::TreeInput(rows)
        }
    }
}

impl Report {
    /// Reconstruct the entire caller handoff for a normally completed collector
    /// on the 0..=20 input path. Return the original report at unmodeled boundaries.
    pub fn into_small_consumer(mut self) -> Result<ConsumerRows, Self> {
        if self.stop.is_some() || self.rows.len() > 20 {
            return Err(self);
        }
        self.rows.sort_by_key(|row| row[0]);
        Ok(ConsumerRows::from_post_sort(self.rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FlatCursor, collect};
    #[test]
    fn completed_collector_keeps_last_payload_at_the_caller_boundary() {
        let positions = [(10000_u64, 2_i64), (0, 3), (10000, 4)].map(|(key, quantity)| {
            let mut row = [0; 72];
            row[..8].copy_from_slice(&key.to_le_bytes());
            row[24..32].copy_from_slice(&quantity.to_le_bytes());
            row
        });
        let mut oracle = [0; 96];
        oracle[32..40].copy_from_slice(&10_i64.to_le_bytes());
        let mut cursor = FlatCursor {
            first: &positions[..2],
            second: &positions[2..],
            consumed: 0,
        };
        let result = collect(&mut cursor, &[oracle], 100, 100, &mut 1000);
        assert_eq!(
            result.into_small_consumer().unwrap(),
            ConsumerRows::Flat(vec![[0, 3, 0, 30], [10000, 4, 0, 40]])
        );
    }

    #[test]
    fn large_or_stopped_reports_retain_their_original_rows() {
        let rows = vec![[7, 2, 3, 4]; 21];
        let report = Report {
            rows: rows.clone(),
            local_consumed: 23,
            stop: None,
        };
        let returned = report.into_small_consumer().unwrap_err();
        assert_eq!(returned.rows, rows);
        assert_eq!(returned.local_consumed, 23);
        let stopped = Report {
            rows: vec![],
            local_consumed: 1,
            stop: Some(crate::Stop::OracleBounds { key: 1 }),
        };
        assert!(matches!(
            stopped.into_small_consumer().unwrap_err().stop,
            Some(crate::Stop::OracleBounds { key: 1 })
        ));
    }
}
