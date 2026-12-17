// SPDX-License-Identifier: MIT
#[path = "../../../src/node115-fee-point-classifier/selection.rs"]
mod selection;
use node115_fee_point_classifier::Classification::*;
use selection::Direction::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

fn main() {
    let classes = [
        FirstProductNegative,
        NetAndBaseNegative,
        SecondProductNegative,
        RoundedMagnitudeAtLeastQuantity,
        Pass,
    ];
    let bounds = [0, 1, i64::MAX as u64, 1 << 63, u64::MAX];
    for direction in [Lower, Higher] {
        for previous in classes {
            for incoming in classes {
                for candidate in bounds {
                    for initial in bounds {
                        let shared = AtomicU64::new(initial);
                        let local =
                            direction.select_failure(previous, incoming, candidate, &shared);
                        let stops = bounds
                            .map(|fresh| direction.stop_after_point(local, candidate, fresh) as u8);
                        println!(
                            "{} {} {:?}",
                            classes.iter().position(|&x| x == local).unwrap(),
                            shared.load(Relaxed),
                            stops
                        );
                    }
                }
            }
        }
    }
}
