#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
use serde::de::{self, Deserializer, Error as DeError, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::num::{NonZeroU64, NonZeroU8};

// Natural (unwinding, non-inline-never, real Visitor) Copy & Drop types across sizes 1..256 B
// so ThinLTO emits direct PLT32 `e8` calls AND exact Vec/SeqDeserializer unwind landing pads!
macro_rules! def_nat_copy {
    ($name:ident, $elem:ty, $n:literal, $zero:expr) => {
        #[derive(Clone, Copy)]
        #[repr(C)]
        pub struct $name(pub [$elem; $n]);
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(stringify!($name))
                    }
                    fn visit_u64<E: DeError>(self, v: u64) -> Result<$name, E> {
                        if std::hint::black_box(v) == 0xdead_beef_cafe_0001 {
                            panic!("nat_copy");
                        }
                        if std::hint::black_box(v) == 0xdead_beef_cafe_0002 {
                            return Err(E::custom(format_args!("nc {}", v)));
                        }
                        Ok($name([$zero; $n]))
                    }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let mut arr = [$zero; $n];
                        let mut i = 0usize;
                        while let Some(x) = seq.next_element::<u64>()? {
                            if i < $n {
                                arr[i] = x as $elem;
                                i += 1;
                            }
                        }
                        if std::hint::black_box(i) == 0x7fff_ffff {
                            return Err(A::Error::custom(format_args!("nc {}", i)));
                        }
                        Ok($name(arr))
                    }
                    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$name, A::Error> {
                        let mut arr = [$zero; $n];
                        let mut i = 0usize;
                        while let Some((_k, v)) = map.next_entry::<String, u64>()? {
                            if i < $n {
                                arr[i] = v as $elem;
                                i += 1;
                            }
                        }
                        Ok($name(arr))
                    }
                }
                deserializer.deserialize_struct(stringify!($name), &["a", "b"], V)
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                std::hint::black_box(self);
                if std::hint::black_box(false) {
                    panic!("ser");
                }
                s.serialize_u64(self.0[0] as u64)
            }
        }
    };
}

macro_rules! def_nat_drop {
    ($name:ident, $words:literal) => {
        #[derive(Clone)]
        #[repr(C)]
        pub struct $name {
            pub s: String,
            pub p: [u64; $words],
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(stringify!($name))
                    }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let s = seq.next_element::<String>()?.unwrap_or_default();
                        let mut p = [0u64; $words];
                        for slot in &mut p {
                            *slot = seq.next_element::<u64>()?.unwrap_or(0);
                        }
                        if std::hint::black_box(s.len()) == 0x7fff_ffff {
                            return Err(A::Error::custom(format_args!("nd {}", s.len())));
                        }
                        Ok($name { s, p })
                    }
                    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$name, A::Error> {
                        let mut s = String::new();
                        let mut p = [0u64; $words];
                        let mut i = 0usize;
                        while let Some((k, v)) = map.next_entry::<String, u64>()? {
                            if i == 0 {
                                s = k;
                            }
                            if i < $words {
                                p[i] = v;
                                i += 1;
                            }
                        }
                        Ok($name { s, p })
                    }
                }
                deserializer.deserialize_struct(stringify!($name), &["s", "p"], V)
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                std::hint::black_box(self);
                if std::hint::black_box(false) {
                    panic!("ser");
                }
                s.serialize_str(&self.s)
            }
        }
    };
}

macro_rules! def_nat_niche_copy {
    ($name:ident, $words:literal) => {
        #[derive(Clone, Copy)]
        #[repr(C)]
        pub struct $name {
            pub tag: NonZeroU64,
            pub p: [u64; $words],
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(stringify!($name))
                    }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let mut p = [0u64; $words];
                        for slot in &mut p {
                            *slot = seq.next_element::<u64>()?.unwrap_or(0);
                        }
                        if std::hint::black_box(p.len()) == 0x7fff_ffff {
                            return Err(A::Error::custom(format_args!("nn {}", p.len())));
                        }
                        Ok($name { tag: NonZeroU64::MIN, p })
                    }
                }
                deserializer.deserialize_struct(stringify!($name), &["t", "p"], V)
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                std::hint::black_box(self);
                s.serialize_u64(self.tag.get())
            }
        }
    };
}

// Copy sizes: 1, 2, 4, 8, 12, 16, 20, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 144, 160, 192, 224, 256
def_nat_copy!(Nc1, u8, 1, 0u8);
def_nat_copy!(Nc2, u8, 2, 0u8);
def_nat_copy!(Nc4, u32, 1, 0u32);
def_nat_copy!(Nc8, u64, 1, 0u64);
def_nat_copy!(Nc12, u32, 3, 0u32);
def_nat_copy!(Nc16, u64, 2, 0u64);
def_nat_copy!(Nc20, u8, 20, 0u8);
def_nat_copy!(Nc24, u64, 3, 0u64);
def_nat_copy!(Nc32, u64, 4, 0u64);
def_nat_copy!(Nc40, u64, 5, 0u64);
def_nat_copy!(Nc48, u64, 6, 0u64);
def_nat_copy!(Nc56, u64, 7, 0u64);
def_nat_copy!(Nc64, u64, 8, 0u64);
def_nat_copy!(Nc72, u64, 9, 0u64);
def_nat_copy!(Nc80, u64, 10, 0u64);
def_nat_copy!(Nc88, u64, 11, 0u64);
def_nat_copy!(Nc96, u64, 12, 0u64);
def_nat_copy!(Nc104, u64, 13, 0u64);
def_nat_copy!(Nc112, u64, 14, 0u64);
def_nat_copy!(Nc120, u64, 15, 0u64);
def_nat_copy!(Nc128, u64, 16, 0u64);
def_nat_copy!(Nc144, u64, 18, 0u64);
def_nat_copy!(Nc160, u64, 20, 0u64);
def_nat_copy!(Nc192, u64, 24, 0u64);
def_nat_copy!(Nc256, u64, 32, 0u64);

// Drop sizes (String=24 + words*8): 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 176, 192, 208, 224, 240, 256, 288, 320
def_nat_drop!(Nd24, 0);
def_nat_drop!(Nd32, 1);
def_nat_drop!(Nd40, 2);
def_nat_drop!(Nd48, 3);
def_nat_drop!(Nd56, 4);
def_nat_drop!(Nd64, 5);
def_nat_drop!(Nd72, 6);
def_nat_drop!(Nd80, 7);
def_nat_drop!(Nd88, 8);
def_nat_drop!(Nd96, 9);
def_nat_drop!(Nd104, 10);
def_nat_drop!(Nd112, 11);
def_nat_drop!(Nd120, 12);
def_nat_drop!(Nd128, 13);
def_nat_drop!(Nd136, 14);
def_nat_drop!(Nd144, 15);
def_nat_drop!(Nd152, 16);
def_nat_drop!(Nd160, 17);
def_nat_drop!(Nd176, 19);
def_nat_drop!(Nd192, 21);
def_nat_drop!(Nd208, 23);
def_nat_drop!(Nd224, 25);
def_nat_drop!(Nd256, 29);

// Niche Copy sizes: 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 96, 112, 128
def_nat_niche_copy!(Nn8, 0);
def_nat_niche_copy!(Nn16, 1);
def_nat_niche_copy!(Nn24, 2);
def_nat_niche_copy!(Nn32, 3);
def_nat_niche_copy!(Nn40, 4);
def_nat_niche_copy!(Nn48, 5);
def_nat_niche_copy!(Nn56, 6);
def_nat_niche_copy!(Nn64, 7);
def_nat_niche_copy!(Nn72, 8);
def_nat_niche_copy!(Nn80, 9);
def_nat_niche_copy!(Nn96, 11);
def_nat_niche_copy!(Nn128, 15);

#[derive(Clone, Copy)]
pub struct Nn1(pub NonZeroU8);
impl<'de> Deserialize<'de> for Nn1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Nn1;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Nn1")
            }
            fn visit_u64<E: DeError>(self, v: u64) -> Result<Nn1, E> {
                if std::hint::black_box(v) == 999 {
                    return Err(E::custom(format_args!("nn1 {}", v)));
                }
                Ok(Nn1(NonZeroU8::MIN))
            }
        }
        deserializer.deserialize_any(V)
    }
}
impl Serialize for Nn1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(self.0.get())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Unt<T> {
    A(T),
    B(u64),
}

pub fn probe_type<T: for<'de> Deserialize<'de> + Serialize>(buf: &[u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<Vec<T>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<Option<T>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<(T, u64)>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<(u64, T)>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<[T; 2]>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<BTreeMap<u64, T>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<BTreeMap<String, T>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<HashMap<String, T>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<VecDeque<T>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<Box<[T]>>(buf));
    let _ = std::hint::black_box(rmp_serde::from_slice::<Unt<Vec<T>>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<Vec<T>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<Option<T>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<(T, u64)>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<(u64, T)>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<BTreeMap<String, T>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<HashMap<String, T>>(buf));
    let _ = std::hint::black_box(serde_json::from_slice::<Unt<Vec<T>>>(buf));
    let v: Vec<T> = Vec::new();
    let _ = std::hint::black_box(rmp_serde::to_vec(&v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(&v));
    let _ = std::hint::black_box(serde_json::to_vec(&v));
}

pub fn exercise_all() {
    let args: Vec<String> = std::env::args().collect();
    let buf = if args.len() > 1 { args[1].as_bytes() } else { &[0x90u8, 0x00, 0x01][..] };
    probe_type::<Nc1>(buf);
    probe_type::<Nc2>(buf);
    probe_type::<Nc4>(buf);
    probe_type::<Nc8>(buf);
    probe_type::<Nc12>(buf);
    probe_type::<Nc16>(buf);
    probe_type::<Nc20>(buf);
    probe_type::<Nc24>(buf);
    probe_type::<Nc32>(buf);
    probe_type::<Nc40>(buf);
    probe_type::<Nc48>(buf);
    probe_type::<Nc56>(buf);
    probe_type::<Nc64>(buf);
    probe_type::<Nc72>(buf);
    probe_type::<Nc80>(buf);
    probe_type::<Nc88>(buf);
    probe_type::<Nc96>(buf);
    probe_type::<Nc104>(buf);
    probe_type::<Nc112>(buf);
    probe_type::<Nc120>(buf);
    probe_type::<Nc128>(buf);
    probe_type::<Nc144>(buf);
    probe_type::<Nc160>(buf);
    probe_type::<Nc192>(buf);
    probe_type::<Nc256>(buf);

    probe_type::<Nd24>(buf);
    probe_type::<Nd32>(buf);
    probe_type::<Nd40>(buf);
    probe_type::<Nd48>(buf);
    probe_type::<Nd56>(buf);
    probe_type::<Nd64>(buf);
    probe_type::<Nd72>(buf);
    probe_type::<Nd80>(buf);
    probe_type::<Nd88>(buf);
    probe_type::<Nd96>(buf);
    probe_type::<Nd104>(buf);
    probe_type::<Nd112>(buf);
    probe_type::<Nd120>(buf);
    probe_type::<Nd128>(buf);
    probe_type::<Nd136>(buf);
    probe_type::<Nd144>(buf);
    probe_type::<Nd152>(buf);
    probe_type::<Nd160>(buf);
    probe_type::<Nd176>(buf);
    probe_type::<Nd192>(buf);
    probe_type::<Nd208>(buf);
    probe_type::<Nd224>(buf);
    probe_type::<Nd256>(buf);

    probe_type::<Nn1>(buf);
    probe_type::<Nn8>(buf);
    probe_type::<Nn16>(buf);
    probe_type::<Nn24>(buf);
    probe_type::<Nn32>(buf);
    probe_type::<Nn40>(buf);
    probe_type::<Nn48>(buf);
    probe_type::<Nn56>(buf);
    probe_type::<Nn64>(buf);
    probe_type::<Nn72>(buf);
    probe_type::<Nn80>(buf);
    probe_type::<Nn96>(buf);
    probe_type::<Nn128>(buf);
}
