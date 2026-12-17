#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
use serde::ser::SerializeStruct;
use std::io::BufWriter;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[repr(transparent)]
#[derive(Debug)]
struct K1(u8);
impl serde::Serialize for K1 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0 as u64)
    }
}
#[repr(transparent)]
#[derive(Debug)]
struct K2(u8);
impl serde::Serialize for K2 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if core::hint::black_box(self.0) == 255 {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.0 as u64)
    }
}
#[repr(transparent)]
#[derive(Debug)]
struct K3(u8);
#[inline(never)]
fn k3_serialize_field<S: serde::ser::SerializeStruct>(st: &mut S, v: &K3) -> Result<(), S::Error> {
    if core::hint::black_box((v as *const K3) as usize) == 0 {
        return Ok(());
    }
    st.serialize_field("k3", &v.0)
}
#[inline(never)]
fn k3_end<S: serde::ser::SerializeStruct>(st: S) -> Result<S::Ok, S::Error> {
    st.end()
}

// Variant A: matches 0x44d27a0 (814 B): f3 = K1, k3_end
#[repr(C)]
#[derive(Debug)]
struct Bridge2Json44d27a0 {
    f14: K3, _p0: [u8; 23],
    f0: K2, _p1: [u8; 71],
    f2: K1, _p2: [u8; 31],
    f6: K3, _p3: [u8; 55],
    f7: K3, _p4: [u8; 55],
    f9: K3, _p5: [u8; 55],
    f10: K3, _p6: [u8; 55],
    f1: K1, _p7: [u8; 31],
    f4: K3, _p8: [u8; 31],
    f8: K3, _p9: [u8; 31],
    f3: K1, _p10: [u8; 7],
    f11: K1, _p11: [u8; 7],
    f12: K1, _p12: [u8; 7],
    f5: K1, _p13: [u8; 11],
    f13: K1,
}
impl serde::Serialize for Bridge2Json44d27a0 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Bridge2", 15)?;
        st.serialize_field("eth_id_to_deposit_votes", &self.f0)?;
        st.serialize_field("finished_deposits_data", &self.f1)?;
        st.serialize_field("dvp", &self.f2)?;
        st.serialize_field("dvpd", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("lfd", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.serialize_field("bal", &self.f11)?;
        st.serialize_field("last_pruned_deposit_block_number", &self.f12)?;
        st.serialize_field("oaw", &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        k3_end(core::hint::black_box(st))
    }
}

// Variant B: matches 0x5afb5a0 (932 B): f3 = K2, st.end()
#[repr(C)]
#[derive(Debug)]
struct Bridge2Json5afb5a0 {
    f14: K3, _p0: [u8; 23],
    f0: K2, _p1: [u8; 71],
    f2: K1, _p2: [u8; 31],
    f6: K3, _p3: [u8; 55],
    f7: K3, _p4: [u8; 55],
    f9: K3, _p5: [u8; 55],
    f10: K3, _p6: [u8; 55],
    f1: K1, _p7: [u8; 31],
    f4: K3, _p8: [u8; 31],
    f8: K3, _p9: [u8; 31],
    f3: K2, _p10: [u8; 7],
    f11: K1, _p11: [u8; 7],
    f12: K1, _p12: [u8; 7],
    f5: K1, _p13: [u8; 11],
    f13: K1,
}
impl serde::Serialize for Bridge2Json5afb5a0 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Bridge2", 15)?;
        st.serialize_field("eth_id_to_deposit_votes", &self.f0)?;
        st.serialize_field("finished_deposits_data", &self.f1)?;
        st.serialize_field("dvp", &self.f2)?;
        st.serialize_field("dvpd", &self.f3)?;
        k3_serialize_field(&mut st, &self.f4)?;
        st.serialize_field("lfd", &self.f5)?;
        k3_serialize_field(&mut st, &self.f6)?;
        k3_serialize_field(&mut st, &self.f7)?;
        k3_serialize_field(&mut st, &self.f8)?;
        k3_serialize_field(&mut st, &self.f9)?;
        k3_serialize_field(&mut st, &self.f10)?;
        st.serialize_field("bal", &self.f11)?;
        st.serialize_field("last_pruned_deposit_block_number", &self.f12)?;
        st.serialize_field("oaw", &self.f13)?;
        k3_serialize_field(&mut st, &self.f14)?;
        st.end()
    }
}

struct CollectStrTrigger(u64);
impl serde::Serialize for CollectStrTrigger {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("0x{:x}", self.0))
    }
}

#[inline(never)]
fn pin_ser<T: serde::Serialize, S: serde::Serializer>() {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as serde::Serialize>::serialize::<S>;
    core::hint::black_box(f);
}

#[inline(never)]
fn exercise_collect_str(n: u64) {
    use serde_json::ser::PrettyFormatter;
    let mut v64: Vec<u64> = Vec::new();
    v64.reserve(n as usize);
    v64.push(n);
    let mut v128: Vec<u128> = Vec::new();
    v128.reserve(n as usize);
    v128.push(n as u128);
    let mut v32: Vec<u32> = Vec::new();
    v32.reserve(n as usize);
    v32.push(n as u32);
    let _ = core::hint::black_box((v64, v128, v32));
    let c = CollectStrTrigger(n);
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>, PrettyFormatter<'_>>>();
    let _ = core::hint::black_box(serde_json::to_vec(&c));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&c));
}

#[inline(never)]
fn exercise_ser<T: serde::Serialize>() {
    use rmp_serde::config::{DefaultConfig, StructMapConfig};
    use serde_json::ser::PrettyFormatter;
    pin_ser::<T, &mut serde_json::Serializer<&mut Vec<u8>>>();
    pin_ser::<T, &mut serde_json::Serializer<Vec<u8>>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<T, &mut serde_json::Serializer<Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut BufWriter<std::fs::File>>>();
    pin_ser::<T, serde_json::value::Serializer>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>();
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 { return; }
    exercise_collect_str(n as u64);
    exercise_ser::<Bridge2Json44d27a0>();
    exercise_ser::<Bridge2Json5afb5a0>();
}
