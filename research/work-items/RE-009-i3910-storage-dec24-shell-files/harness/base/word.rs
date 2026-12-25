/// Stand-in for 0x1501360 (timestamp and random word); only its signature matters here.
#[inline(never)]
pub fn word() -> String {
    format!("{:?}_{}", std::time::SystemTime::now(), std::env::args().count())
}
