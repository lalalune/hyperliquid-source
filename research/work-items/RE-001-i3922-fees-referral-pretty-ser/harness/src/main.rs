//! RE-001 #3922 (fees owner). Models of two #115 pretty-JSON struct serializers:
//! 0x2745bb0 (struct with one field, required: Amount) and 0x2745e10 (code, nReferrals, referralStates).
//! Type names are inferred; field names and the Amount formatter (0x44a61d0, RE-012 info amount
//! chain) come from #115. The Company structs, the Vec<u64>/Vec<u32> users and pin_ser are build devices,
//! not claims about the node.
use serde::Serialize;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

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
pub struct ReferrerStateEntry { pub user: String, pub cum_vlm: u64 }

pub struct Required<'a> { pub required: &'a Amount }

pub struct Referrals<'a> { pub code: &'a String, pub n_referrals: &'a usize, pub referral_states: &'a Vec<ReferrerStateEntry> }



impl Serialize for Required<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let Required { required } = *self;
        let mut st = s.serialize_struct("Required", 1)?;
        st.serialize_field("required", required)?;
        st.end()
    }
}
impl Serialize for Referrals<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let Referrals { code, n_referrals, referral_states } = *self;
        let mut st = s.serialize_struct("Referrals", 3)?;
        st.serialize_field("code", code)?;
        st.serialize_field("nReferrals", n_referrals)?;
        st.serialize_field("referralStates", referral_states)?;
        st.end()
    }
}
#[derive(Serialize)]
pub struct Company0 { pub name0: String, pub count0: usize, pub flag0: String, pub z0: usize }
#[derive(Serialize)]
pub struct Company1 { pub name1: String, pub count1: usize, pub flag1: String, pub z1: usize }
#[derive(Serialize)]
pub struct Company2 { pub name2: String, pub count2: usize, pub flag2: String, pub z2: usize }
#[derive(Serialize)]
pub struct Company3 { pub name3: String, pub count3: usize, pub flag3: String, pub z3: usize }
#[derive(Serialize)]
pub struct Company4 { pub name4: String, pub count4: usize, pub flag4: String, pub z4: usize }
#[derive(Serialize)]
pub struct Company5 { pub name5: String, pub count5: usize, pub flag5: String, pub z5: usize }
fn main() {
    pin_ser::<Company0, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();
    pin_ser::<Company1, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();
    pin_ser::<Company2, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();
    pin_ser::<Company3, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();
    pin_ser::<Company4, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();
    pin_ser::<Company5, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();

    let mut w: Vec<u64> = Vec::new(); w.push(n_hint()); w.extend_from_slice(&[1,2,3]); core::hint::black_box(&w);
    let mut wq: Vec<u32> = Vec::new(); wq.push(n_hint() as u32); wq.reserve(n_hint() as usize); core::hint::black_box(&wq);

    let n: usize = std::env::args().count();
    let f = Amount(n as f64);
    let s = String::from("abc"); let vs = vec![ReferrerStateEntry{user: s.clone(), cum_vlm: 1}];
    let v: Vec<u8> = Vec::new();
    let x = Required { required: &f };
    pin_ser::<Required, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();
    core::hint::black_box(&x);
    let y = Referrals { code: &s, n_referrals: &n, referral_states: &vs };
    pin_ser::<Referrals, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>();
    core::hint::black_box(&y);
    std::process::exit(v.len() as i32);
}
#[inline(never)]
fn pin_ser<T: serde::Serialize, S: serde::Serializer>() { let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as serde::Serialize>::serialize::<S>; core::hint::black_box(f); }
#[inline(never)]
fn n_hint() -> u64 { core::hint::black_box(7) }
