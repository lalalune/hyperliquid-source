// Included after the existing Stamp and Query definitions in the scratch crate.
pub struct NodeIp(pub std::net::Ipv4Addr);

impl Serialize for NodeIp {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_variant("NodeIp", 0, "Ip", &self.0)
    }
}

#[repr(transparent)]
pub struct Event<T>(pub (&'static str, T));

impl Serialize for Event<&Query> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_borrowed(&self.0)
    }
}

impl Serialize for Event<NodeIp> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_inline(&self.0)
    }
}

#[inline(never)]
pub fn query(w: &mut Writer, event: Event<&Query>) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), event));
    now
}

#[inline(never)]
pub fn address(w: &mut Writer, event: Event<NodeIp>) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), event));
    now
}

#[inline(never)]
pub fn query_at(liner: &mut Liner, now: NaiveDateTime, event: Event<&Query>) {
    put(liner, &now, &(Stamp(now), event));
}

#[inline(never)]
pub fn address_at(liner: &mut Liner, now: NaiveDateTime, event: Event<NodeIp>) {
    put(liner, &now, &(Stamp(now), event));
}

// Keep the shared borrowed-vector formatter visible in this codegen unit.
#[inline(never)]
pub fn retain_pairs() {
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(
        std::net::Ipv4Addr::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
    );
    #[cfg(not(ordinary))]
    black_box(serde::ser::format_u8 as *const ());
    black_box(query as *const ());
    black_box(address_text as *const ());
    black_box(address as *const ());
    black_box(query_at as *const ());
    black_box(address_at as *const ());
}

#[inline(never)]
pub fn address_text(value: std::net::Ipv4Addr) -> Vec<u8> {
    let mut writer = serde_json::Serializer::new(Vec::with_capacity(17));
    value.serialize(&mut writer).unwrap();
    writer.into_inner()
}
