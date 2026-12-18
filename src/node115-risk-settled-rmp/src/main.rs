#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize, Default)]
pub struct TaggedName {
    #[serde(rename = "t")]
    pub tag: std::cell::Cell<u64>,
    #[serde(rename = "n")]
    pub name: String,
}

#[derive(Serialize, Default)]
pub struct SideMap(pub [TaggedName; 2]);

#[derive(Serialize, Default)]
pub struct OutcomeDeployer(pub Address);

#[derive(Default)]
pub struct Address(pub [u8; 20]);

impl Serialize for Address {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}

#[derive(Serialize, Default)]
pub struct OutcomeSpec {
    #[serde(rename = "s")]
    pub sides: SideMap,
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "d")]
    pub description: String,
    #[serde(rename = "D")]
    pub deployer: Option<OutcomeDeployer>,
    #[serde(rename = "f")]
    pub fee: f64,
}

#[derive(Serialize, Default)]
pub struct OutcomeEntry {
    #[serde(rename = "o")]
    pub spec: OutcomeSpec,
    #[serde(rename = "f")]
    pub fee: f64,
    #[serde(rename = "d")]
    pub description: String,
}

fn writers<T: Serialize + Default>() {
    let v = T::default();
    let _ = black_box(rmp_serde::to_vec(black_box(&v)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&v)));
    let mut m = std::collections::BTreeMap::new();
    m.insert(1u64, v);
    let _ = black_box(rmp_serde::to_vec(black_box(&m)));
}
fn main() {
    // A second array instantiation keeps the tuple end calls out of line.
    writers::<[u8; 20]>();
    writers::<OutcomeEntry>();
    writers::<OutcomeSpec>();
    writers::<TaggedName>();
    writers::<SideMap>();
    writers::<OutcomeDeployer>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(OutcomeSpec, sides), 0);
        assert_eq!(offset_of!(OutcomeSpec, name), 64);
        assert_eq!(offset_of!(OutcomeSpec, description), 88);
        assert_eq!(offset_of!(OutcomeSpec, fee), 112);
        assert_eq!(offset_of!(OutcomeSpec, deployer), 120);
        assert_eq!(size_of::<OutcomeSpec>(), 144);
        assert_eq!(offset_of!(OutcomeEntry, spec), 0);
        assert_eq!(offset_of!(OutcomeEntry, description), 144);
        assert_eq!(offset_of!(OutcomeEntry, fee), 168);
        assert_eq!(size_of::<OutcomeEntry>(), 176);
    }

    #[test]
    fn positional_and_buffered() {
        let mut value = OutcomeEntry::default();
        value.fee = -0.0;
        let mut expected = vec![
            0x93, 0x95, 0x92, 0x92, 0, 0xa0, 0x92, 0, 0xa0, 0xa0, 0xa0, 0xc0,
        ];
        for fee in [0.0_f64, -0.0] {
            expected.push(0xcb);
            expected.extend_from_slice(&fee.to_be_bytes());
        }
        expected.push(0xa0);
        assert_eq!(rmp_serde::to_vec(&value).unwrap(), expected);
        let mut serializer = rmp_serde::Serializer::new(Vec::new());
        value.serialize(&mut serializer).unwrap();
        assert_eq!(serializer.into_inner(), expected);
    }

    #[test]
    fn named_and_deployer() {
        let mut value = OutcomeEntry::default();
        let mut addr = [0; 20];
        addr[19] = 0xaf;
        value.spec.deployer = Some(OutcomeDeployer(Address(addr)));
        let encoded = rmp_serde::to_vec_named(&value).unwrap();
        assert!(encoded.starts_with(b"\x83\xa1o\x85\xa1s\x92"));
        let field = b"\xa1D\xd9\x2a0x00000000000000000000000000000000000000af\xa1f\xcb";
        assert!(encoded.windows(field.len()).any(|part| part == field));
        assert!(encoded.ends_with(b"\xa1f\xcb\0\0\0\0\0\0\0\0\xa1d\xa0"));
    }
}
