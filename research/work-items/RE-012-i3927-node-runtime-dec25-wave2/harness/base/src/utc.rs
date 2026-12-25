use chrono::{DateTime, Utc};
#[inline(never)]
pub fn now() -> DateTime<Utc> {
    Utc::now()
}
