use serde::{Serialize, Serializer};
pub struct Stamp(chrono::DateTime<chrono::Utc>);
struct Iso<'a>(&'a &'a Stamp);
impl std::fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0 .0, f)
    }
}
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Iso(&self))
    }
}
#[inline(never)]
fn write_event(
    w: &mut base::records::Writer,
    record: (&str, serde_json::Value),
) -> chrono::DateTime<chrono::Utc> {
    let now = chrono::Utc::now();
    #[cfg(direct)]
    w.write(now.naive_utc(), &(Stamp(now), record));
    #[cfg(not(direct))]
    w.write(now.naive_utc(), &row(now, record));
    now
}
#[inline(always)]
fn row<T>(n: chrono::DateTime<chrono::Utc>, x: T) -> (Stamp, T) {
    (Stamp(n), x)
}
