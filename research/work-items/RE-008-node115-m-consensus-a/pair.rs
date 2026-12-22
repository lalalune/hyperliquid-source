pub type Rejected<'a, T> = (Stamp, Event<(&'a str, Key, T, &'a str, &'a ConsensusError)>);

#[inline(never)]
pub fn reject_local(liner: &mut Liner, time: &NaiveDateTime, row: &Rejected<'_, Peer>) {
    put(liner, time, row)
}

#[inline(never)]
pub fn reject_remote(liner: &mut Liner, time: &NaiveDateTime, row: &Rejected<'_, Key>) {
    put(liner, time, row)
}

impl<T: Serialize> Serialize for Event<(&str, Key, T, &str, &ConsensusError)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.rejected_fields(&self.0)
    }
}
