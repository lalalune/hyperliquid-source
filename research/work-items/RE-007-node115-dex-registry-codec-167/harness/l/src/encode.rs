//! Independently authored serializer probe for the optional HIP-3 `ss` field.
use serde::Serialize;
use std::collections::VecDeque;

/// The established sorted-ring map, serialized as a sequence of pairs.
impl<K: Serialize, V: Serialize> Serialize for crate::L1Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self { Self::Small(rows) => serializer.collect_seq(rows), Self::Large(rows) => serializer.collect_seq(rows) }
    }
}

/// Layout-equivalent stand-in: two ring-backed tables, as in the target record.
#[derive(Serialize, Default)]
pub struct Hip3StarState {
    #[serde(rename = "as", default, skip_serializing_if = "crate::L1Map::is_empty")]
    pub approved: crate::L1Map<u64, u64>,
    #[serde(default, skip_serializing_if = "crate::L1Map::is_empty")]
    pub mes: crate::L1Map<u64, u64>,
}

#[derive(Serialize)]
pub enum MainOrHip3 {
    Hip3 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ss: Option<Hip3StarState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        df: Option<VecDeque<(u64, u64)>>,
    },
}

pub fn state(approved: bool, mes: bool) -> Hip3StarState {
    let mut out = Hip3StarState::default();
    if approved { out.approved = crate::L1Map::from_unique_rows(vec![(1, 2)]).unwrap(); }
    if mes { out.mes = crate::L1Map::from_unique_rows(vec![(3, 4)]).unwrap(); }
    out
}

pub fn envelope(ss: Option<Hip3StarState>) -> MainOrHip3 {
    MainOrHip3::Hip3 { ss, df: None }
}

pub fn owned(value: &MainOrHip3, named: bool) -> Vec<u8> {
    if named {
        let mut serializer = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
        value.serialize(&mut serializer).unwrap();
        serializer.into_inner()
    } else {
        let mut serializer = rmp_serde::Serializer::new(Vec::new());
        value.serialize(&mut serializer).unwrap();
        serializer.into_inner()
    }
}

pub fn borrowed(value: &MainOrHip3, named: bool, out: &mut Vec<u8>) {
    if named {
        value.serialize(&mut rmp_serde::Serializer::new(out).with_struct_map()).unwrap();
    } else {
        value.serialize(&mut rmp_serde::Serializer::new(out)).unwrap();
    }
}

pub fn run() {
    for named in [false, true] {
        for value in [envelope(None), envelope(Some(state(false, false))), envelope(Some(state(true, true)))] {
            let encoded = if named { rmp_serde::to_vec_named(&value) } else { rmp_serde::to_vec(&value) };
            std::hint::black_box((encoded.unwrap(), owned(&value, named), { let mut out = Vec::new(); borrowed(&value, named, &mut out); out }));
        }
    }
}
