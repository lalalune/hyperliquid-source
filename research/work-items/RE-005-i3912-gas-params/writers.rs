#[inline(never)]
fn field<W: serde::ser::SerializeStruct, T: Serialize>(
    w: &mut W,
    key: &'static str,
    value: &T,
) -> Result<(), W::Error> {
    w.serialize_field(key, value)
}
impl Serialize for GasAuctionChangeParams {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut w = s.serialize_struct("GasAuctionChangeParams", 4)?;
        w.serialize_field("d", &self.d)?;
        field(&mut w, "s", &self.s)?;
        w.serialize_field("i", &self.i)?;
        field(&mut w, "m", &self.m)?;
        w.end()
    }
}

impl Serialize for Other {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut w = s.serialize_struct("Other", 4)?;
        let optional = std::hint::black_box(
            field::<S::SerializeStruct, Option<Unvalidated<u64>>> as fn(&mut _, _, &_) -> _,
        );
        let value = std::hint::black_box(
            field::<S::SerializeStruct, Unvalidated<u64>> as fn(&mut _, _, &_) -> _,
        );
        optional(&mut w, "k", &self.k)?;
        value(&mut w, "n", &self.n)?;
        value(&mut w, "p", &self.p)?;
        optional(&mut w, "q", &self.q)?;
        w.end()
    }
}

pub struct Count(pub Option<NonZeroU64>);

impl Serialize for Count {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        count(self.0, s)
    }
}

#[inline(never)]
fn count<S: serde::Serializer>(n: Option<NonZeroU64>, s: S) -> Result<S::Ok, S::Error> {
    match n {
        Some(value) => s.serialize_some(&Unvalidated(value)),
        None => s.serialize_none(),
    }
}

// Separate library call keeps Vec growth shared across crate boundaries.
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Base {
    Vote(BaseVote),
}
#[derive(Serialize)]
pub enum BaseVote {
    Pair(bool, Tiny),
}
#[derive(Serialize)]
pub struct Tiny {
    pub tag: bool,
    pub amount: u32,
}
