//! Driver for the l1 probe crate (RE-007-node115-dex-registry-cooldown-366f170, MIT).
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use l1::{dexreg_cooldown, Cooldowns};

fn main() {
    let c: &Cooldowns = std::hint::black_box(None::<&Cooldowns>).unwrap();
    let now = std::hint::black_box(NaiveDateTime::MIN);
    let user = std::hint::black_box([0u8; 20]);
    let _ = std::hint::black_box(dexreg_cooldown(c, &now, &user));
}
