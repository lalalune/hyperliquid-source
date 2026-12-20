// The block list is shared by the commit and prune tuples. Calling a
// separate formatter for those fields keeps the two byte widths distinct.
#[derive(Serialize)]
pub struct ConsensusTxHash(pub Wide);
#[derive(Serialize)]
pub struct BlockHash(pub Wide);

pub struct BlockBytesWeight {
    pub n_bytes: u64,
    pub weight: u64,
}
impl Serialize for BlockBytesWeight {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("BlockBytesWeight", 2)?;
        st.serialize_field("n_bytes", &self.n_bytes)?;
        st.serialize_field("weight", &self.weight)?;
        st.end()
    }
}

#[repr(transparent)]
pub struct Prune(pub (&'static str, Vec<BlockHash>));
impl Serialize for Prune {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut seq = s.serialize_tuple(2)?;
        seq.serialize_element(&self.0 .0)?;
        block_list(&mut seq, self.0 .1.as_slice())?;
        seq.end()
    }
}

#[repr(transparent)]
pub struct Commit<'a>(
    pub  (
        &'static str,
        &'static str,
        Vec<BlockHash>,
        &'static str,
        &'a Vec<ConsensusTxHash>,
    ),
);
impl Serialize for Commit<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut seq = s.serialize_tuple(5)?;
        seq.serialize_element(&self.0 .0)?;
        seq.serialize_element(&self.0 .1)?;
        block_list(&mut seq, self.0 .2.as_slice())?;
        seq.serialize_element(&self.0 .3)?;
        seq.serialize_element(&self.0 .4)?;
        seq.end()
    }
}

#[repr(transparent)]
pub struct Sizes<'a>(pub (&'static str, &'a Vec<(Key, BlockBytesWeight)>));
impl Serialize for Sizes<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.borrowed_series(&self.0)
    }
}

#[repr(transparent)]
pub struct Expired(pub (&'static str, Vec<(Stamp, Key)>));
impl Serialize for Expired {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.owned_series(&self.0)
    }
}

#[inline(never)]
pub fn prune_at(liner: &mut Liner, now: NaiveDateTime, msg: Prune) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn commit_at(liner: &mut Liner, now: NaiveDateTime, msg: Commit<'_>) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn sizes_at(liner: &mut Liner, now: NaiveDateTime, msg: Sizes<'_>) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn expired_at(liner: &mut Liner, now: NaiveDateTime, msg: Expired) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn retain() {
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(prune_at as *const ());
    black_box(commit_at as *const ());
    black_box(sizes_at as *const ());
    black_box(expired_at as *const ());
    #[cfg(not(ordinary))]
    black_box(serde_json::ser::discard::<std::io::Error> as *const ());
}

#[inline(never)]
pub fn block_list<S: serde::ser::SerializeTuple>(
    seq: &mut S,
    hashes: &[BlockHash],
) -> Result<(), S::Error> {
    seq.serialize_element(hashes)
}
