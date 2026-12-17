#![allow(dead_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
mod build_mode;
#[path = "../../../src/node115-base/src/scheduled.rs"]
mod scheduled;
#[path = "../../../src/node115-base/src/supervision.rs"]
mod supervision;
mod worker {
    include!("../../../src/node115-base/src/worker.rs");

    // Retain the unspecialized drop path across a potentially unwinding call.
    pub fn cancelled(report: Reporter, f: fn()) {
        f();
        drop(report);
    }
}

struct Reading {
    name: String,
    threshold: f64,
    secondary: f64,
}

impl worker::SchedulingObserver for Reading {
    fn create(name: &str, threshold: f64, secondary: f64) -> Self {
        Self {
            name: name.into(),
            threshold,
            secondary,
        }
    }

    fn record(&mut self, count: u64, seconds: f64) {
        std::hint::black_box((self, count, seconds));
    }
}

static OBSERVERS: worker::Observers<Reading> = worker::Observers::new();

fn launch(name: &str, flag: bool, task: scheduled::Task) {
    worker::handoff(
        name,
        flag,
        task,
        || &OBSERVERS,
        |msg| println!("{msg}"),
        |c| std::process::exit(c),
    )
}

pub fn roots() {
    std::hint::black_box(worker::cancelled as *const ());
    std::hint::black_box(launch as *const ());
}
