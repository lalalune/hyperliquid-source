//! The latency observer of one step of the L1 task, made when the step is first seen. Independent source. MIT.
#[path = "../../../../../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
mod observer;
use host::Name;
use l1_map::Entry;
use observer::Observer;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    RecoveredSignerToUser,
    BeginBlock,
    DeliverSignedActions,
    EndBlock,
    Commit,
    RespHashCheck,
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RecoveredSignerToUser => "RecoveredSignerToUser",
            Self::BeginBlock => "BeginBlock",
            Self::DeliverSignedActions => "DeliverSignedActions",
            Self::EndBlock => "EndBlock",
            Self::Commit => "Commit",
            Self::RespHashCheck => "RespHashCheck",
        })
    }
}

const TASK: &str = "l1";

fn finite(x: f64) -> f64 {
    if x.is_finite() { x } else { 0.0 }
}

/// Calls `or_insert_with` through a pointer that the compiler cannot see through, so that it stays a function.
fn first_use<'a, F: FnOnce() -> Observer>(entry: Entry<'a, Step, Observer>, make: F) -> &'a mut Observer {
    let call: fn(Entry<'a, Step, Observer>, F) -> &'a mut Observer = std::hint::black_box(Entry::or_insert_with::<F>);
    call(entry, make)
}

#[inline(never)]
pub fn observe<'a>(entry: Entry<'a, Step, Observer>, step: Step, scale: bool) -> &'a mut Observer {
    first_use(entry, || {
        let limit = match step {
            Step::RecoveredSignerToUser => match host::name() {
                Name::N10 | Name::N19 | Name::N20 | Name::N21 | Name::N22 | Name::N23 | Name::N24 | Name::N25 | Name::N26 | Name::N32 => 0.15,
                _ => 0.08,
            },
            Step::BeginBlock => 0.03,
            Step::DeliverSignedActions => 0.32,
            Step::EndBlock => 0.05,
            Step::Commit | Step::RespHashCheck => 0.01,
        };
        let share = finite(limit / 10.0);
        let prefix = "seq_task";
        let mut observer = Observer::new(0, share, &{ std::fmt::format(format_args!("{}/{}/{}", prefix, TASK, step)) });
        if scale {
            observer.scaled = true;
        }
        observer.fine = Some(limit);
        observer
    })
}

/// A second instance keeps `insert_entry` and the map insert from being inlined into the first; it is not compared.
#[inline(never)]
pub fn other<'a>(entry: Entry<'a, Step, Observer>, step: Step) -> &'a mut Observer {
    first_use(entry, || Observer::new(1, 1.0, &step.to_string()))
}
