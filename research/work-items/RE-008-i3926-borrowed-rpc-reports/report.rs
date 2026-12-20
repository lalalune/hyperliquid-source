// Appended to the prior query fields and consensus error enum in the probe.
#[repr(C)]
#[derive(Serialize)]
pub struct Status {
    pub n: u64,
    pub last_block_hash: Option<BlockHash>,
}
#[repr(transparent)]
pub struct Report<A, B>(pub (&'static str, A, B));
impl<A: Serialize, B: Serialize> Serialize for Report<&A, B> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.reply(&self.0)
    }
}
impl Serialize for Report<Key, String> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.note(&self.0)
    }
}
pub type Response<'a> = Report<&'a Query, Result<Status, &'a ConsensusError>>;
pub type Disconnect = Report<Key, String>;
pub type Expiry = (&'static str, std::net::SocketAddr, String);

#[inline(never)]
pub fn response(w: &mut Writer, x: &Response) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
#[inline(never)]
pub fn response_at(liner: &mut Liner, now: NaiveDateTime, x: &Response) {
    put(liner, &now, &(Stamp(now), x));
}

#[inline(never)]
pub fn disconnect(w: &mut Writer, x: &Disconnect) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
#[inline(never)]
pub fn disconnect_at(liner: &mut Liner, now: NaiveDateTime, x: &Disconnect) {
    put(liner, &now, &(Stamp(now), x));
}

#[inline(never)]
pub fn expiry(w: &mut Writer, x: &Expiry) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
#[inline(never)]
pub fn expiry_at(liner: &mut Liner, now: NaiveDateTime, x: &Expiry) {
    put(liner, &now, &(Stamp(now), x));
}

pub fn retain() {
    black_box(owned as *const ());
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(Status::serialize::<&mut serde_json::Serializer<Vec<u8>>> as *const ());
    black_box(response as *const ());
    black_box(response_at as *const ());
    black_box(disconnect as *const ());
    black_box(disconnect_at as *const ());
    black_box(expiry as *const ());
    black_box(expiry_at as *const ());
}

#[inline(never)]
pub fn owned(w: &mut Writer, x: (&str, Key, std::net::SocketAddr)) {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
}
