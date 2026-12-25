//! Stand-in for the UTC clock.
#[derive(Clone, Copy)]
pub struct Utc { pub day: i32, pub sec: u32, pub nano: u32 }
#[inline(never)]
pub fn utc_now() -> Utc { let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap(); Utc { day: (d.as_secs() / 86400) as i32, sec: (d.as_secs() % 86400) as u32, nano: d.subsec_nanos() } }
