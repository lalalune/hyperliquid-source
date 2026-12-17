//! Checkpoint sampling in node #115, 0x5b298d0 and 0x5b2a130.
use chrono::{NaiveDate, NaiveDateTime, Timelike};
use global_constants::AwsName;
use node115_base::bucket_guard::observer::{ObserverStats, Report, Totals, deadline};
use node115_base::timespec_difference::Timestamp;
use std::{collections::BTreeMap, fmt};

/// The display table at 0x7c6438 has six arms. Only the first five
/// have direct calls in the two traced L1 owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum L1Step {
    RecoveredSignerToUser,
    BeginBlock,
    DeliverSignedActions,
    EndBlock,
    Commit,
    RespHashCheck,
}

// The two host formatters are independent of diagnostic Debug output.
// The numeric arm at 0x44e99a0 passes an unsigned word by reference.
struct BeginBlockKey(u64);

impl fmt::Display for BeginBlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

// 0x41c9f80 selects a literal and tail-calls Formatter::write_str.
impl fmt::Display for L1Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecoveredSignerToUser => f.write_str("RecoveredSignerToUser"),
            Self::BeginBlock => f.write_str("BeginBlock"),
            Self::DeliverSignedActions => f.write_str("DeliverSignedActions"),
            Self::EndBlock => f.write_str("EndBlock"),
            Self::Commit => f.write_str("Commit"),
            Self::RespHashCheck => f.write_str("RespHashCheck"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    BeginBlock(u64),
    L1(L1Step),
}

impl Step {
    fn index(self) -> usize {
        match self {
            Self::L1(_) => 0,
            Self::BeginBlock(_) => 1,
        }
    }

    fn parameters(self, aws: AwsName) -> (String, f64, f64) {
        let factor = aws.rodata_4671d0_f64();
        match self {
            Self::BeginBlock(key) => (
                format!("seq_task/begin_block/{}", BeginBlockKey(key)),
                0.01 * factor,
                0.01,
            ),
            Self::L1(step) => {
                // 0x4da7edd indexes 0x917580 only for discriminants 10..=32.
                let secondary = match step {
                    L1Step::RecoveredSignerToUser => match aws.discriminant() {
                        10 | 19..=26 | 32 => 0.15,
                        _ => 0.08,
                    },
                    L1Step::BeginBlock => 0.03,
                    L1Step::DeliverSignedActions => 0.32,
                    L1Step::EndBlock => 0.05,
                    L1Step::Commit | L1Step::RespHashCheck => 0.01,
                };
                (
                    format!("seq_task/l1/{step}"),
                    (secondary / 10.0) * factor,
                    secondary,
                )
            }
        }
    }
}

/// Settings captured on the first observation of a key.
pub struct StepObserver {
    pub name: String,
    pub primary_seconds: f64,
    pub secondary_seconds: f64,
    date: NaiveDate,
    stats: ObserverStats,
}

impl StepObserver {
    fn new(step: Step, aws: AwsName, mut utc: impl FnMut() -> NaiveDateTime) -> Self {
        let (name, primary_seconds, secondary_seconds) = step.parameters(aws);
        let start = utc();
        let date = utc().date();
        Self {
            name,
            primary_seconds,
            secondary_seconds,
            date,
            stats: ObserverStats::new(start, date, false),
        }
    }

    pub fn day_totals(&self) -> Totals {
        self.stats.day_totals()
    }
}

/// A view of the scratch map before cleanup. The native collectors
/// release their temporary pointer vectors without publishing them.
#[derive(Debug, PartialEq, Eq)]
pub struct StepGrouping {
    pub by_date: BTreeMap<NaiveDate, Vec<(u64, Step)>>,
    pub collections: u8,
}

#[derive(Debug, PartialEq)]
pub struct StepSample {
    pub seconds: f64,
    pub report: Option<Report>,
    pub grouping: Option<StepGrouping>,
}

#[derive(Default)]
struct Group {
    observers: BTreeMap<Step, StepObserver>,
    last: Option<NaiveDateTime>,
}

impl Group {
    fn group_if_due(&mut self, now: NaiveDateTime) -> Option<StepGrouping> {
        if self.last.is_some_and(|last| now <= deadline(&last, 15.0)) {
            return None;
        }
        self.last = Some(now);
        let mut by_date = BTreeMap::<_, Vec<_>>::new();
        for (&key, observer) in &self.observers {
            by_date
                .entry(observer.date)
                .or_default()
                .push((observer.day_totals().count, key));
        }
        // The collectors run independently at 0x5b29cba and 0x5b29e02
        // (0x5b2a51a and 0x5b2a662 for L1).
        let collections = u8::from(by_date.len() >= 3)
            + u8::from(by_date.len() >= 2 && now.num_seconds_from_midnight() >= 360);
        Some(StepGrouping {
            by_date,
            collections,
        })
    }
}

/// The optional pair at +0x12a0 and +0x12d8. Each has its own cadence.
pub struct StepSamplers {
    aws: AwsName,
    groups: Option<[Group; 2]>,
}

impl StepSamplers {
    /// The auxiliary setter's byte +0x18 controls both groups at 0x51d0856.
    pub fn new(enabled: bool, aws: AwsName) -> Self {
        Self {
            aws,
            groups: enabled.then(Default::default),
        }
    }

    pub fn observer(&self, step: Step) -> Option<&StepObserver> {
        self.groups.as_ref()?[step.index()].observers.get(&step)
    }

    /// Clock readings are relative to a common monotonic origin. The second
    /// reading starts the next interval before any observer lookup. UTC reads
    /// for observer initialization, recording and grouping are independent.
    pub fn sample(
        &mut self,
        step: Step,
        checkpoint: &mut Timestamp,
        mut monotonic: impl FnMut() -> Timestamp,
        mut utc: impl FnMut() -> NaiveDateTime,
    ) -> Option<StepSample> {
        let group = &mut self.groups.as_mut()?[step.index()];
        let seconds = monotonic()
            .difference(*checkpoint)
            .unwrap_or_default()
            .as_secs_f64();
        *checkpoint = monotonic();
        let observer = group
            .observers
            .entry(step)
            .or_insert_with(|| StepObserver::new(step, self.aws, &mut utc));
        let now = utc();
        observer.date = now.date();
        let report = observer.stats.record(1, seconds, || now);
        let grouping = group.group_if_due(utc());
        Some(StepSample {
            seconds,
            report,
            grouping,
        })
    }
}
