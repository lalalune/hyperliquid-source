// Appended to the query formatter and consensus error declarations in the
// private tuple probe. The extra Conflict wrapper retains two independently
// typed paths into the shared ConsensusError encoder.
#[derive(Serialize)]
pub enum Registration {
    Registered(Option<BlockHash>),
    NotNew(ConsensusError),
    Equivocation(Conflict),
}

#[repr(transparent)]
pub struct Event<T>(pub T);
pub type Local = Event<(&'static str, Key, Peer, &'static str)>;
pub type Remote = Event<(&'static str, Key, Key, &'static str)>;
pub type Eviction = Event<(&'static str, Key, String)>;
pub type RegistrationRow<'a> = Event<(&'static str, Key, &'a Registration)>;
#[inline(never)]
pub fn local_at(liner: &mut Liner, now: NaiveDateTime, msg: Local) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn remote_at(liner: &mut Liner, now: NaiveDateTime, msg: Remote) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn eviction_at(liner: &mut Liner, now: NaiveDateTime, msg: Eviction) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn registration_at(liner: &mut Liner, now: NaiveDateTime, msg: RegistrationRow<'_>) {
    put(liner, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn retain() {
    #[cfg(not(ordinary))]
    black_box(serde_json::ser::discard::<std::io::Error> as *const ());
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(unknown_at as *const ());
    black_box(local_at as *const ());
    black_box(remote_at as *const ());
    black_box(eviction_at as *const ());
    black_box(registration_at as *const ());
}

impl Serialize for Local {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.tx_fields(&self.0)
    }
}

impl Serialize for Remote {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.tx_fields(&self.0)
    }
}

impl Serialize for Eviction {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.evict_fields(&self.0)
    }
}

impl Serialize for RegistrationRow<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.block_fields(&self.0)
    }
}

#[repr(transparent)]
#[derive(Serialize)]
pub struct Conflict(pub ConsensusError);

pub type Unknown<'a> = Event<(&'static str, &'a Vec<&'a Key>)>;
impl Serialize for Unknown<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.list_fields(&self.0)
    }
}
#[inline(never)]
pub fn unknown_at(liner: &mut Liner, now: NaiveDateTime, msg: Unknown<'_>) {
    put(liner, &now, &(Stamp(now), msg));
}
