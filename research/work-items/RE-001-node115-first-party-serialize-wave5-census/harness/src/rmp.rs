#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
use serde::ser::SerializeStruct;
use std::collections::BTreeMap;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[repr(transparent)]
#[derive(Debug)]
struct R2(u8);
impl serde::Serialize for R2 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if core::hint::black_box((self as *const Self) as usize) == 0 {
            return Err(serde::ser::Error::custom("e"));
        }
        s.serialize_u64(self.0 as u64)
    }
}
#[repr(transparent)]
#[derive(Debug)]
struct R2S(u8);
#[inline(never)]
fn r2s_helper<S: serde::Serializer>(s: S, v: &R2S) -> Result<S::Ok, S::Error> {
    if core::hint::black_box((v as *const R2S) as usize) == 0 {
        return Err(serde::ser::Error::custom("e"));
    }
    s.serialize_u64(v.0 as u64)
}
impl serde::Serialize for R2S {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        r2s_helper(s, self)
    }
}

#[repr(C)]
#[derive(Debug)]
struct SerStructFam19 {
    f0: R2S,
    _p0: [u8; 71],
    f1: R2S,
    _p1: [u8; 71],
    f2: R2S,
    _p2: [u8; 71],
    f3: R2S,
    _p3: [u8; 71],
    f4: R2S,
}
impl serde::Serialize for SerStructFam19 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam19", 5)?;
        st.serialize_field("user_to_main_agent", &self.f0)?;
        st.serialize_field("user_to_extra_agents", &self.f1)?;
        st.serialize_field("agent_to_user", &self.f2)?;
        st.serialize_field("address_to_nonce_set", &self.f3)?;
        st.serialize_field("user_to_pending_agent_removals", &self.f4)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam20 {
    f0: R2S,
    _p0: [u8; 71],
    f1: R2S,
    _p1: [u8; 71],
    f2: R2S,
    _p2: [u8; 71],
    f3: R2S,
    _p3: [u8; 31],
    f4: R2S,
}
impl serde::Serialize for SerStructFam20 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam20", 5)?;
        st.serialize_field("sots", &self.f0)?;
        st.serialize_field("sotq", &self.f1)?;
        st.serialize_field("sqts", &self.f2)?;
        st.serialize_field("sqp", &self.f3)?;
        st.serialize_field("sqpq", &self.f4)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam21 {
    f0: R2S,
    _p0: [u8; 71],
    f1: R2S,
}
impl serde::Serialize for SerStructFam21 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam21", 2)?;
        st.serialize_field("user_to_sub_accounts", &self.f0)?;
        st.serialize_field("sub_account_to_master", &self.f1)?;
        st.end()
    }
}
#[repr(C)]
#[derive(Debug)]
struct SerStructFam22 {
    f0: R2,
    _p0: [u8; 2063],
    f1: R2,
    _p1: [u8; 2063],
    f2: R2,
}
impl serde::Serialize for SerStructFam22 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SerStructFam22", 3)?;
        st.serialize_field("accounts_hash", &self.f0)?;
        st.serialize_field("contracts_hash", &self.f1)?;
        st.serialize_field("storage_hash", &self.f2)?;
        st.end()
    }
}

#[inline(never)]
fn pin_ser<T: serde::Serialize, S: serde::Serializer>() {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as serde::Serialize>::serialize::<S>;
    core::hint::black_box(f);
}

#[inline(never)]
fn exercise_rmp_triggers(n: u64) {
    let v: Vec<u64> = (0..n).collect();
    let mut m: BTreeMap<u64, u64> = BTreeMap::new();
    for i in 0..n { m.insert(i, i); }
    let mut buf = Vec::new();
    let _ = core::hint::black_box(serde::Serialize::serialize(&v, &mut rmp_serde::Serializer::new(&mut buf)));
    let _ = core::hint::black_box(serde::Serialize::serialize(&m, &mut rmp_serde::Serializer::new(&mut buf)));
    let _ = core::hint::black_box(serde::Serialize::serialize(&v, &mut rmp_serde::Serializer::new(&mut buf).with_struct_map()));
    let _ = core::hint::black_box(serde::Serialize::serialize(&m, &mut rmp_serde::Serializer::new(&mut buf).with_struct_map()));
    let _ = core::hint::black_box(buf);
}

#[inline(never)]
fn exercise_rmp<T: serde::Serialize>() {
    use rmp_serde::config::{DefaultConfig, StructMapConfig};
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<Vec<u8>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>>();
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 { return; }
    exercise_rmp_triggers(n as u64);
    exercise_rmp::<SerStructFam19>();
    exercise_rmp::<SerStructFam20>();
    exercise_rmp::<SerStructFam21>();
    exercise_rmp::<SerStructFam22>();
}
