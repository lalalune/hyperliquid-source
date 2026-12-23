//! RE-004 #3913. Derived pretty-JSON writer of FReferrerState (0x273ab80) and its two content structs.
//! The enum name, the tag and content keys, the variant names and the field names are #115 strings.
//! Info, Vault, Shown and the Vec users are build devices that give shared helpers more than one caller.
use serde::Serialize;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Amount(pub f64);
impl Serialize for Amount {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_amount(self.0))
    }
}
#[inline(never)]
pub fn format_amount(value: f64) -> String {
    let mut text = format!("{value:.10}");
    if text.is_empty() {
        return text;
    }
    while text.ends_with("0") && (text.len() == 1 || !text.ends_with(".0")) {
        text.truncate(text.len() - 1);
    }
    if text == "-0.0" {
        "0.0".to_owned()
    } else {
        text
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub cum_vlm: Amount,
    pub time_joined: u64,
    pub user: String,
}

#[derive(Serialize)]
#[serde(tag = "stage", content = "data", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum FReferrerState {
    NeedToTrade { required: Amount },
    NeedToCreateCode,
    Ready { code: String, n_referrals: usize, referral_states: Vec<Entry> },
}

#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child { parent_address: String },
    Parent { child_addresses: Vec<String> },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    pub cum_vlm: Amount,
    pub referrer_state: FReferrerState,
    pub name: String,
}
#[derive(Serialize)]
pub struct Vault {
    pub name: String,
    pub relationship: VaultRelationship,
    pub n: usize,
}

pub struct Shown(pub u32);
impl Serialize for Shown {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("0x{:08x}", self.0))
    }
}
pub struct Shown2(pub u64);
impl Serialize for Shown2 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{}:{}", self.0, self.0))
    }
}

type Pretty = &'static mut serde_json::Serializer<&'static mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
#[inline(never)]
fn pin<T: Serialize>() {
    let f: fn(&T, Pretty) -> Result<(), serde_json::Error> = <T as Serialize>::serialize;
    core::hint::black_box(f);
}

fn main() {
    pin::<Vec<Info>>();
    pin::<Vec<Vault>>();
    pin::<Info>();
    pin::<Vault>();
    pin::<FReferrerState>();
    pin::<VaultRelationship>();
    #[cfg(not(feature = "lone_escape"))]
    {
        pin::<Shown>();
        pin::<Shown2>();
    }
    let n = core::hint::black_box(7);
    let mut w: Vec<u64> = Vec::new();
    w.push(n as u64);
    w.extend_from_slice(&[1, 2, 3]);
    core::hint::black_box(&w);
    let mut l: Vec<[u64; 200]> = Vec::new();
    l.reserve(n);
    core::hint::black_box(&l);
    let mut q: Vec<u32> = Vec::new();
    q.push(n as u32);
    q.reserve(n);
    core::hint::black_box(&q);
}

#[test]
fn stages() {
    let show = |s: &FReferrerState| serde_json::to_string_pretty(s).unwrap();
    assert_eq!(show(&FReferrerState::NeedToCreateCode), "{\n  \"stage\": \"needToCreateCode\"\n}");
    let trade = FReferrerState::NeedToTrade { required: Amount(10000.0) };
    assert_eq!(show(&trade), "{\n  \"stage\": \"needToTrade\",\n  \"data\": {\n    \"required\": \"10000.0\"\n  }\n}");
    let ready = FReferrerState::Ready { code: "A\"B".into(), n_referrals: 0, referral_states: vec![] };
    assert_eq!(
        show(&ready),
        "{\n  \"stage\": \"ready\",\n  \"data\": {\n    \"code\": \"A\\\"B\",\n    \"nReferrals\": 0,\n    \"referralStates\": []\n  }\n}"
    );
}
