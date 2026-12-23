// SPDX-License-Identifier: MIT
//! RE-007 #3916. Policy resolution at 0x4209a50, using the duration packet's
//! tagged key. Field labels follow the existing ReferenceOracleConfigs model.
use books::{Key, Map};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enable,
    Auto,
    Disable,
}

#[derive(Clone, Copy)]
pub struct Config {
    mode: Mode,
    n: usize,
    tolerance: f64,
    enabled: bool,
    other: bool,
}

#[derive(Clone, Copy)]
pub struct Change {
    mode: Option<Mode>,
    n: Option<usize>,
    tolerance: Option<f64>,
    enabled: Option<bool>,
    other: Option<bool>,
}

#[repr(C)]
pub struct Policies {
    changes: Map<Key, Change>,
    default: Config,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Policies>() == 56 && offset_of!(Policies, default) == 32);
    assert!(
        size_of::<Config>() == 24
            && offset_of!(Config, n) == 0
            && offset_of!(Config, tolerance) == 8
    );
    assert!(
        offset_of!(Config, mode) == 16
            && offset_of!(Config, enabled) == 17
            && offset_of!(Config, other) == 18
    );
    assert!(
        size_of::<Change>() == 40
            && offset_of!(Change, n) == 0
            && offset_of!(Change, tolerance) == 16
    );
    assert!(
        offset_of!(Change, enabled) == 32
            && offset_of!(Change, other) == 33
            && offset_of!(Change, mode) == 34
    );
    assert!(size_of::<(Key, Change)>() == 56);
};

#[no_mangle]
pub fn resolved(p: &Policies, key: Key) -> Config {
    let defaults = &p.default;
    let value = match &p.changes {
        Map::Small(v) => v
            .binary_search_by(|(k, _)| k.cmp(&key))
            .ok()
            .and_then(|i| v.get(i))
            .map(|x| &x.1),
        Map::Tree(m) => m.get(&key),
    };
    match value {
        Some(c) => merge(defaults, c),
        None => *defaults,
    }
}

fn merge(d: &Config, c: &Change) -> Config {
    Config {
        mode: c.mode.unwrap_or(d.mode),
        n: c.n.unwrap_or(d.n),
        tolerance: c.tolerance.unwrap_or(d.tolerance),
        enabled: c.enabled.unwrap_or(d.enabled),
        other: c.other.unwrap_or(d.other),
    }
}

mod cases;
fn main() {
    cases::run(std::hint::black_box(resolved));
}
