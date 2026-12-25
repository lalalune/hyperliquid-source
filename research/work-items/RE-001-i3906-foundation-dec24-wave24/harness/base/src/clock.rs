//! Wall clock.
#[inline(never)]
pub fn utc_now() -> chrono::NaiveDateTime {
    chrono::Utc::now().naive_utc()
}
