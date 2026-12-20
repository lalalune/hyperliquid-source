#[repr(C)]
pub struct Item {
    pub key: Key,
    pub suffix: [u8; 8],
}
#[repr(C)]
pub struct Incoming {
    pub items: Vec<Item>,
    pub opaque: [u8; 376],
    pub id: Key,
}
pub type Group<'a> = (&'a Key, Vec<&'a Key>);
#[inline(never)]
pub fn gather(blocks: &[Incoming]) -> Vec<Group<'_>> {
    blocks
        .iter()
        .map(|block| (&block.id, block.items.iter().map(|tx| &tx.key).collect()))
        .collect()
}

#[repr(transparent)]
pub struct Message<'a>(pub (&'static str, &'a Vec<Group<'a>>));
impl Serialize for Message<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.received_groups(&self.0)
    }
}
#[inline(never)]
pub fn received_at(liner: &mut Liner, now: NaiveDateTime, msg: Message<'_>) {
    put(liner, &now, &(Stamp(now), msg))
}

#[inline(never)]
pub fn retain() {
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(received_at as *const ());
    black_box(gather as *const ());
    #[cfg(not(ordinary))]
    black_box(serde_json::ser::discard::<std::io::Error> as *const ());
}
