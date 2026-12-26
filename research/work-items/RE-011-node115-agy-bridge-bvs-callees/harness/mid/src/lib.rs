#![forbid(unsafe_code)]
//! Clean-room Rust reconstruction of serde 1.0.229 `ContentDeserializer<E>::deserialize_seq`
//! instantiations for `BTreeSet<ValidatorProfile>` (`0x3968880` JSON, `0x396d0a0` MessagePack)
//! in Linux x86-64 node #115.

pub mod profile {
    use alt_u256::WireError;
    use serde::Deserialize;
    use std::collections::BTreeSet;

    fn address(text: &str) -> Option<[u8; 20]> {
        let text = text.strip_prefix("0x").unwrap_or(text);
        if text.len() != 40 {
            return None;
        }
        let mut out = [0u8; 20];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        Some(out)
    }

    #[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
    #[serde(try_from = "String")]
    pub struct ValidatorProfile {
        pub power: u64,
        pub validator: [u8; 20],
        pub signer: [u8; 20],
    }

    impl TryFrom<String> for ValidatorProfile {
        type Error = WireError;

        #[inline(never)]
        fn try_from(text: String) -> Result<Self, WireError> {
            let parts: Vec<&str> = text.split('-').collect();
            if parts.len() != 3 {
                return Err(WireError::E341);
            }
            let power = parts[0].parse().map_err(|_| WireError::E340)?;
            let validator = address(parts[1]).ok_or(WireError::E187)?;
            let signer = address(parts[2]).ok_or(WireError::E187)?;
            Ok(ValidatorProfile {
                power,
                validator,
                signer,
            })
        }
    }

    #[derive(Deserialize)]
    #[serde(tag = "type")]
    pub enum PTagged {
        S(BTreeSet<ValidatorProfile>),
        T { a: String, b: String },
    }

    #[inline(never)]
    pub fn de_p_json(s: &str) -> serde_json::Result<PTagged> {
        serde_json::from_str(s)
    }

    #[inline(never)]
    pub fn de_p_rmp(b: &[u8]) -> Result<PTagged, rmp_serde::decode::Error> {
        rmp_serde::from_slice(b)
    }

    #[inline(never)]
    pub fn keep_tf(s: String) -> Result<ValidatorProfile, WireError> {
        ValidatorProfile::try_from(s)
    }
}

pub mod bvs {
    use super::profile::ValidatorProfile;
    use serde::Deserialize;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    pub struct Epoch(pub u64);

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    pub struct BridgeValidatorSet {
        pub profiles: BTreeSet<ValidatorProfile>,
        pub epoch: Epoch,
    }

    #[derive(Deserialize)]
    #[serde(tag = "type")]
    pub enum BTagged {
        A(BridgeValidatorSet),
        B(BTreeSet<ValidatorProfile>),
        C {
            x: BTreeSet<ValidatorProfile>,
            s1: String,
            s2: String,
            s3: String,
        },
    }

    #[inline(never)]
    pub fn de_b_json(s: &str) -> serde_json::Result<BTagged> {
        serde_json::from_str(s)
    }

    #[inline(never)]
    pub fn de_b_rmp(b: &[u8]) -> Result<BTagged, rmp_serde::decode::Error> {
        rmp_serde::from_slice(b)
    }

    #[inline(never)]
    pub fn ins_set(s: &mut BTreeSet<ValidatorProfile>, v: ValidatorProfile) -> bool {
        s.insert(v)
    }

    #[inline(never)]
    pub fn drop_set(s: BTreeSet<ValidatorProfile>) {
        drop(s);
    }

    #[inline(never)]
    pub fn bm1(m: &mut BTreeMap<u64, String>, k: u64, v: String) -> Option<String> {
        m.insert(k, v)
    }

    #[inline(never)]
    pub fn bm2(m: &mut BTreeMap<String, Vec<u64>>, k: String, v: Vec<u64>) -> Option<Vec<u64>> {
        m.insert(k, v)
    }

    #[inline(never)]
    pub fn bm3(m: &mut BTreeMap<[u8; 32], [u8; 64]>, k: [u8; 32], v: [u8; 64]) -> Option<[u8; 64]> {
        m.insert(k, v)
    }

    #[inline(never)]
    pub fn ds1(s: BTreeSet<String>) {
        drop(s);
    }

    #[inline(never)]
    pub fn ds2(s: BTreeSet<Vec<u8>>) {
        drop(s);
    }

    #[inline(never)]
    pub fn ds3(s: BTreeSet<(u64, String)>) {
        drop(s);
    }

    #[inline(never)]
    pub fn ds4(s: BTreeSet<(String, Vec<u64>)>) {
        drop(s);
    }

    #[inline(never)]
    pub fn ds5(s: BTreeSet<[String; 2]>) {
        drop(s);
    }

    #[inline(never)]
    pub fn ds6(s: BTreeSet<(u128, String, Vec<u8>)>) {
        drop(s);
    }

    #[inline(never)]
    pub fn bm4(m: &mut BTreeMap<u128, Vec<String>>, k: u128, v: Vec<String>) -> Option<Vec<String>> {
        m.insert(k, v)
    }
}

#[cfg(test)]
mod tests {
    use super::bvs::{de_b_json, BTagged, Epoch};
    use super::profile::{de_p_json, ValidatorProfile};

    #[test]
    fn validator_profile_try_from_parses_and_rejects() {
        let ok = ValidatorProfile::try_from(
            "42-0x1111111111111111111111111111111111111111-0x2222222222222222222222222222222222222222".to_string(),
        )
        .ok().unwrap();
        assert_eq!(ok.power, 42);
        assert_eq!(ok.validator, [0x11; 20]);
        assert_eq!(ok.signer, [0x22; 20]);
        assert!(ValidatorProfile::try_from("bad".to_string()).is_err());
        assert!(ValidatorProfile::try_from("notnum-0x00-0x00".to_string()).is_err());
    }

    #[test]
    fn tagged_bvs_json_decodes_profiles_and_epoch() {
        let j = r#"{"type":"A","profiles":["7-0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],"epoch":9}"#;
        match de_b_json(j).unwrap() {
            BTagged::A(bvs) => {
                assert_eq!(bvs.epoch, Epoch(9));
                assert_eq!(bvs.profiles.len(), 1);
            }
            _ => panic!("expected variant A"),
        }
        let bad = r#"{"type":"S","0":["invalid"]}"#;
        assert!(de_p_json(bad).is_err());
    }
}
