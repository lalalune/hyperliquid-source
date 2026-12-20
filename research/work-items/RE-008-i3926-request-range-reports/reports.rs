use std::collections::BTreeSet;
#[derive(Eq, Ord, PartialEq, PartialOrd)]
#[cfg_attr(ordinary, derive(Serialize))]
pub enum Reason {
    CertifiedTwoChain,
    CommitTx,
    CommitBlock,
    VoteTx,
    VoteBlock,
    Propose,
}

#[cfg(not(ordinary))]
impl Serialize for Reason {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::CertifiedTwoChain => s.serialize_unit_variant("Reason", 0, "CertifiedTwoChain"),
            Self::CommitTx => s.serialize_unit_variant("Reason", 1, "CommitTx"),
            Self::CommitBlock => s.serialize_unit_variant("Reason", 2, "CommitBlock"),
            Self::VoteTx => s.serialize_unit_variant("Reason", 3, "VoteTx"),
            Self::VoteBlock => s.serialize_unit_variant("Reason", 4, "VoteBlock"),
            Self::Propose => s.serialize_unit_variant("Reason", 5, "Propose"),
        }
    }
}

#[repr(transparent)]
pub struct Request<'a>(pub (&'static str, &'a Query, &'a Reasons));
impl Serialize for Request<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.request_fields(&self.0)
    }
}

#[inline(never)]
pub fn request_at(l: &mut Liner, now: NaiveDateTime, row: Request<'_>) {
    put(l, &now, &(Stamp(now), row));
}

#[repr(transparent)]
pub struct Cleared<'a>(pub (&'static str, u64, u64, &'a Vec<Query>));
impl Serialize for Cleared<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.pruned_fields(&self.0)
    }
}

#[inline(never)]
pub fn cleared_at(l: &mut Liner, now: NaiveDateTime, row: Cleared<'_>) {
    put(l, &now, &(Stamp(now), row));
}

#[inline(never)]
pub fn retain() {
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(request_at as *const ());
    black_box(cleared_at as *const ());
    #[cfg(not(ordinary))]
    black_box(serde_json::ser::discard::<std::io::Error> as *const ());
}

#[repr(transparent)]
pub struct Reasons(pub BTreeSet<Reason>);
#[cfg(ordinary)]
impl Serialize for Reasons {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[cfg(not(ordinary))]
impl Serialize for Reasons {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut iter = self.0.iter();
        let mut seq = s.serialize_seq(Some(iter.len()))?;
        while let Some(v) = iter.next() {
            seq.serialize_element(v)?;
        }
        seq.end()
    }
}
