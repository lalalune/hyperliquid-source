//! Runs the unit tests of the two modules against the probe's Tokio build.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/scheduled.rs"]
mod scheduled;
#[path = "../../../src/node115-base/src/supervision.rs"]
mod supervision;
