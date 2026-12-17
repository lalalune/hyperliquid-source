//! Boundaries that the node keeps in other units. No logger is claimed.
use net_utils::rate_config::LogFields;
use node115_base::time::Sample;

#[inline(never)]
#[track_caller]
pub fn report(fields: LogFields, message: std::fmt::Arguments<'_>) {
    std::hint::black_box((fields, message, std::panic::Location::caller()));
}

/// Same layout as the crate-private cadence, for the source controls only.
pub struct Gate {
    interval: f64,
    last: Option<Sample>,
}

impl Gate {
    #[inline(never)]
    pub fn tick(&mut self, now: Sample) -> bool {
        let due = self.last.is_none_or(|last| last + self.interval < now);
        if due {
            self.last = Some(now);
        }
        due
    }
}
