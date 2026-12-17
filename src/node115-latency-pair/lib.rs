//! Raw signed-pair numeric projections, not a clock or metrics/storage API.
#![no_std]
#![forbid(unsafe_code)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PairProjection {
    pub observer_value: f64,
    /// Pre-observer-call slot; subsequent record use requires its preservation.
    pub saved_value: f64,
}
fn pair_value(mut wide: i64, mut narrow: i32) -> f64 {
    if wide < 0 && narrow > 0 {
        wide += 1;
        narrow -= 1_000_000_000;
    }
    let value = wide as f64 + narrow as f64 / 1_000_000_000.0;
    if value > 0.0 {
        value
    } else {
        0.0
    }
}
pub fn uncapped_pair(wide: i64, narrow: i32) -> f64 {
    pair_value(wide, narrow)
}
pub fn capped_pair(wide: i64, narrow: i32) -> PairProjection {
    let value = pair_value(wide, narrow);
    PairProjection {
        observer_value: value.min(60.0),
        saved_value: value,
    }
}
#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;
    #[test]
    fn frozen_native_rows() {
        for row in include_str!("target-smoke.tsv").lines() {
            let f: Vec<_> = row.split('\t').collect();
            let wide: i64 = f[1].parse().unwrap();
            let narrow: i32 = f[2].parse().unwrap();
            if f[0] == "0" {
                assert_eq!(f.len(), 4);
                assert_eq!(
                    uncapped_pair(wide, narrow).to_bits(),
                    f[3].parse::<u64>().unwrap(),
                    "{row}"
                );
            } else {
                assert_eq!(f[0], "1");
                assert_eq!(f.len(), 5);
                let p = capped_pair(wide, narrow);
                assert_eq!(
                    p.observer_value.to_bits(),
                    f[3].parse::<u64>().unwrap(),
                    "{row}"
                );
                assert_eq!(
                    p.saved_value.to_bits(),
                    f[4].parse::<u64>().unwrap(),
                    "{row}"
                );
            }
        }
    }
}

/// Project the two lanes after the initial clock read in #115 at 0x51c9a9f.
/// Each tuple holds the raw date, seconds and fractional words in memory order.
/// The first observer runs before the second difference is requested. The
/// returned projection supplies the second observer and its pre-cap saved slot.
/// None means no anchor. Provider errors stop at the corresponding call site.
pub fn project_sample<E>(
    anchor: [u32; 3],
    incoming: [u32; 3],
    finish: [u32; 3],
    flags: u32,
    mut difference: impl FnMut([u32; 3], [u32; 3]) -> Result<(i64, i32), E>,
    observe_first: impl FnOnce(f64),
) -> Result<Option<PairProjection>, E> {
    if anchor[0] == 0 {
        return Ok(None);
    }
    if flags as u8 != 0 {
        // The caller compares even the low date bits ignored by the provider.
        let key = |[date, seconds, nanos]: [u32; 3]| (date as i32, seconds, nanos);
        let delay = if key(anchor) < key(incoming) {
            0.0
        } else {
            let (wide, narrow) = difference(anchor, incoming)?;
            uncapped_pair(wide, narrow)
        };
        observe_first(delay);
    }
    let (wide, narrow) = difference(finish, anchor)?;
    Ok(Some(capped_pair(wide, narrow)))
}
