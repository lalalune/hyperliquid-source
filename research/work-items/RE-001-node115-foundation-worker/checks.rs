//! Runs the unit tests of the worker modules against the probe's dependency builds.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
mod build_mode;
#[path = "../../../src/node115-base/src/scheduled.rs"]
mod scheduled;
#[path = "../../../src/node115-base/src/supervision.rs"]
mod supervision;
#[path = "../../../src/node115-base/src/worker.rs"]
mod worker;
