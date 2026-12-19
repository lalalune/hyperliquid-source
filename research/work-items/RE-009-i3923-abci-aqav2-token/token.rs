pub struct User([u8; 20]);

impl Serialize for User {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}

pub struct Fixed([u8; 20]);

impl Serialize for Fixed {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(const_hex::Buffer::<20, true>::new().format(&self.0))
        } else {
            binary(s, &self.0)
        }
    }
}

#[derive(Serialize)]
pub struct DayHistory {
    s: u64,
    r: f64,
    i: u64,
    a: bool,
}

#[derive(Serialize)]
pub struct Token {
    tes: User,
    trs: User,
    tea: Fixed,
    erc: Fixed,
    ie: bool,
    wo: L1Map<std::num::NonZeroI32, u64>,
    ts: u64,
    h: L1Map<std::num::NonZeroI32, DayHistory>,
}

#[inline(never)]
fn save_token(g: &Token, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

#[inline(never)]
fn binary<S: Serializer>(s: S, bytes: &[u8]) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(bytes)
}

// Additional probe root only. Keep both serializer functions callable with
// the same concrete serializer as the token, including a dynamic byte count.
pub struct Blob(Vec<u8>);

impl Serialize for Blob {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        black_box(Fixed::serialize::<S> as fn(&Fixed, S) -> _);
        binary(s, &self.0)
    }
}

#[inline(never)]
fn save_blob(g: &Blob, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
