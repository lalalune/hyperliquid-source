// SPDX-License-Identifier: MIT
//! Compile-only #115 probe for the limits watcher at 0x16e5ba0.
//! Derived from the RE-001 foundation tracker-reload-ring harness.
use base::boundary::{Cadence, LogFields, report};
use node115_base::{
    limited_display::LimitedDisplay,
    time::{NaiveDateTime, modified_time, utc_now},
};
use serde::de::DeserializeOwned;
use std::mem::ManuallyDrop;

pub struct FileModTimeTracker<T> {
    pub path: String,
    pub modified: NaiveDateTime,
    pub value: T,
    pub checks: Cadence,
    pub error: Option<anyhow::Error>,
}

impl<T: DeserializeOwned> FileModTimeTracker<T> {
    #[track_caller]
    #[inline(never)]
    pub fn reload_if_changed(&mut self) -> bool {
        if !self.checks.tick(&utc_now()) {
            return false;
        }
        let path = self.path.as_str();
        let result = modified_time(path);
        let Ok(stamp) = result else {
            return false;
        };
        if stamp > self.modified {
            let decoded = &mut reader::read_config::<T>(path);
            // SAFETY: read_config constructs the tag and corresponding union field
            // together. Each path moves the live field once and never reads it again.
            if decoded.failed {
                let error = unsafe { ManuallyDrop::take(&mut decoded.body.error) };
                report(
                    LogFields::default(),
                    format_args!(
                        "{}",
                        LimitedDisplay(format_args!(
                            "Error updating FileModTimeTracker for {}: {error}",
                            self.path
                        ))
                    ),
                );
                self.error = Some(error);
            } else {
                let value = unsafe { ManuallyDrop::take(&mut decoded.body.value) };
                self.value = value;
                self.modified = stamp;
                self.error = None;
                let _ = node115_base::build_mode::cached_arguments();
                return true;
            }
        }
        false
    }
}

#[global_allocator]
static ALLOCATOR: jem_shim::JemShim = jem_shim::JemShim;

#[derive(serde::Deserialize)]
pub struct EvmRpcConfig {
    pub max_concurrent_expensive_calls: usize,
    pub expensive_call_time_limit: f64,
    pub max_concurrent_get_logs_calls: usize,
    pub get_logs_time_limit: f64,
}

fn main() {
    std::hint::black_box(
        FileModTimeTracker::<EvmRpcConfig>::reload_if_changed as fn(&mut _) -> bool,
    );
}

// 0x1740227, 0x17402a1 store 1, and 0x17402cb, 0x1740378 store 0.
// A payload occupies the adjacent word on failure or four words on success.
// The watcher inspects only the low byte of the tag word at 0x16e5c6c.
mod reader {

    use serde::de::DeserializeOwned;
    use std::mem::ManuallyDrop;

    #[repr(C)]
    pub(super) struct Response<T> {
        pub(super) failed: bool,
        reserved: [u8; 7],
        pub(super) body: Body<T>,
    }

    #[repr(C)]
    pub(super) union Body<T> {
        pub(super) value: ManuallyDrop<T>,
        pub(super) error: ManuallyDrop<anyhow::Error>,
    }

    const _: () = {
        type LimitsReply = Response<super::EvmRpcConfig>;
        assert!(std::mem::size_of::<LimitsReply>() == 40);
        assert!(std::mem::offset_of!(LimitsReply, body) == 8);
    };

    #[inline(never)]
    #[track_caller]
    pub(super) fn read_config<T: DeserializeOwned>(path: &str) -> Response<T> {
        match base::u::read_from_file(path) {
            Ok(value) => Response {
                failed: false,
                reserved: [0; 7],
                body: Body {
                    value: ManuallyDrop::new(value),
                },
            },
            Err(error) => Response {
                failed: true,
                reserved: [0; 7],
                body: Body {
                    error: ManuallyDrop::new(error),
                },
            },
        }
    }
}
