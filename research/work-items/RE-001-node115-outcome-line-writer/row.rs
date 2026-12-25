#[repr(transparent)]
pub struct Outcome<'a>(pub (&'static str, Peer, Query, Result<Status, &'a ConsensusError>));
impl Serialize for Outcome<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.quad(&self.0)
    }
}
#[inline(never)]
pub fn outcome_at(liner: &mut Liner, now: NaiveDateTime, x: &Outcome) {
    base::records::put_owned(liner, &now, &(Stamp(now), x));
}
