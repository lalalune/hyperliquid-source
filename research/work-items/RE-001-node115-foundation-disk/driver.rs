#![allow(dead_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
mod build_mode;
#[path = "../../../src/node115-base/src/disk.rs"]
mod disk;
use std::hint::black_box;
use sysinfo::{DiskExt, System, SystemExt};

#[inline(never)]
pub fn summary(snapshot: &System) -> String {
    disk::usage(snapshot.disks(), |disk| {
        (disk.total_space(), disk.available_space())
    })
}

#[inline(never)]
pub fn check() {
    disk::check_once(System::new_all, summary, &config::SETTINGS);
}

pub fn roots() {
    black_box(summary as *const ());
    black_box(check as *const ());
}
