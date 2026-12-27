#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
pub enum ReferenceOracleMode {
    #[serde(rename = "e")]
    Enable,
    #[serde(rename = "a")]
    Auto,
    #[serde(rename = "d")]
    Disable,
}

#[derive(Serialize)]
pub struct ReferenceOracleConfigChange {
    pub m: Option<ReferenceOracleMode>,
    pub n: Option<usize>,
    pub r: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<bool>,
}

fn main() {
    use rmp_serde::encode::Error;
    black_box((|x: &ReferenceOracleConfigChange| rmp_serde::to_vec_named(x)) as fn(&ReferenceOracleConfigChange) -> Result<Vec<u8>, Error>);
    black_box((|x: &ReferenceOracleConfigChange| rmp_serde::to_vec(x)) as fn(&ReferenceOracleConfigChange) -> Result<Vec<u8>, Error>);
    black_box((|x: &Vec<(u64, ReferenceOracleConfigChange)>| rmp_serde::to_vec_named(x)) as fn(&Vec<(u64, ReferenceOracleConfigChange)>) -> Result<Vec<u8>, Error>);
}

#[cfg(test)]
mod tests {
    use super::{ReferenceOracleConfigChange, ReferenceOracleMode};

    #[test]
    fn encodes_map_and_array_with_optional_k_and_c_skip_rules() {
        let minimal = ReferenceOracleConfigChange {
            m: None,
            n: None,
            r: None,
            k: None,
            c: None,
        };
        let named_min = rmp_serde::to_vec_named(&minimal).unwrap();
        assert_eq!(named_min[0], 0x83); // fixmap(3): m, n, r
        assert_eq!(rmp_serde::to_vec(&minimal).unwrap(), vec![0x93, 0xc0, 0xc0, 0xc0]);

        let full = ReferenceOracleConfigChange {
            m: Some(ReferenceOracleMode::Enable),
            n: Some(42),
            r: Some(0.25),
            k: Some(true),
            c: Some(false),
        };
        let named_full = rmp_serde::to_vec_named(&full).unwrap();
        assert_eq!(named_full[0], 0x85); // fixmap(5): m, n, r, k, c
        assert_eq!(rmp_serde::to_vec(&full).unwrap()[0], 0x95); // fixarray(5)

        for (mode, tag) in [
            (ReferenceOracleMode::Enable, b'e'),
            (ReferenceOracleMode::Auto, b'a'),
            (ReferenceOracleMode::Disable, b'd'),
        ] {
            let v = ReferenceOracleConfigChange {
                m: Some(mode),
                n: None,
                r: None,
                k: Some(false),
                c: None,
            };
            let enc = rmp_serde::to_vec(&v).unwrap();
            assert_eq!(enc[0], 0x94); // fixarray(4): m, n, r, k
            assert_eq!(enc[1], 0xa1); // fixstr(1)
            assert_eq!(enc[2], tag);
        }
    }
}
