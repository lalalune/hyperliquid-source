//! JSON records with derived serializers: the statistics of a profiled lock (0x4771750) and the bundle of a broadcaster
//! (0x53caf10); and the tuple of a TCP report endpoint (0x4781f10). `Other` keeps the field serializers out of line.
use serde::Serialize;

#[derive(Serialize)]
pub struct ProfiledRwLockStats {
    pub n: u64,
    pub total: f64,
    pub max: f64,
}

#[derive(Serialize)]
pub struct SignedAction {
    pub nonce: u64,
    pub vault: Option<String>,
}

pub struct Address(pub [u8; 20]);

impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{:x?}", self.0))
    }
}

#[derive(Serialize)]
pub struct BroadcasterBundle {
    pub signed_actions: Vec<SignedAction>,
    pub broadcaster: Address,
    pub broadcaster_nonce: u64,
}

#[derive(Serialize)]
pub struct Other {
    pub count: u64,
    pub mean: f64,
    pub label: String,
    pub parts: Vec<SignedAction>,
    pub raw: Box<serde_json::value::RawValue>,
}

type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;

#[inline(never)]
pub fn stats(value: &Vec<(String, ProfiledRwLockStats)>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(value)
}

#[inline(never)]
pub fn bundle(value: &Vec<(u64, BroadcasterBundle)>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(value)
}

#[inline(never)]
pub fn other(value: &Other) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(value)
}

pub fn roots() -> [*const (); 3] {
    [ProfiledRwLockStats::serialize::<Json> as *const (), BroadcasterBundle::serialize::<Json> as *const (),
     Other::serialize::<Json> as *const ()]
}

pub fn raw(text: String) -> Box<serde_json::value::RawValue> {
    serde_json::value::RawValue::from_string(text).unwrap()
}

#[derive(Clone, Copy)]
pub enum Direction {
    In,
    Out,
}

/// An endpoint of a TCP report: a tuple of direction, address and port.
pub struct RegistryKey(pub (std::net::Ipv4Addr, u16, Direction));

impl Serialize for RegistryKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let (ip, port, direction) = &self.0;
        let mut fields = serializer.serialize_tuple(3)?;
        match direction {
            Direction::In => fields.serialize_element("In")?,
            Direction::Out => fields.serialize_element("Out")?,
        }
        fields.serialize_element(ip)?;
        fields.serialize_element(port)?;
        fields.end()
    }
}

#[inline(never)]
pub fn endpoints(value: &Vec<(RegistryKey, f64)>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(value)
}

pub fn endpoint() -> *const () {
    RegistryKey::serialize::<Json> as *const ()
}
