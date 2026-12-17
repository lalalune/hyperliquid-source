//! Serde field and variant names in the upper l1-shared visitors.
use rmp_serde::decode::Error;
use serde::de::Error as _;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
#[no_mangle]
pub fn nonce_str(name: &str) -> Result<(), Error> {
    match name {
        "nonce" => Ok(()),
        _ => Err(Error::unknown_field(name, &["nonce"])),
    }
}

#[inline(never)]
#[no_mangle]
pub fn nonce_bytes(name: &[u8]) -> Result<(), Error> {
    match name {
        b"nonce" => Ok(()),
        _ => Err(Error::unknown_field(
            &String::from_utf8_lossy(name),
            &["nonce"],
        )),
    }
}

#[inline(never)]
#[no_mangle]
pub fn json_nonce(name: &[u8]) -> Result<(), serde_json::Error> {
    match name {
        b"nonce" => Ok(()),
        _ => Err(serde_json::Error::unknown_field(
            &String::from_utf8_lossy(name),
            &["nonce"],
        )),
    }
}

#[no_mangle]
#[inline(never)]
pub fn role(v: &str) -> Result<u8, serde_json::Error> {
    match v {
        "bridge-voter" => Ok(0),
        "reference-oracle-publisher" => Ok(1),
        "outcome-voter" => Ok(2),
        "visor" => Ok(3),
        _ => Err(serde_json::Error::unknown_variant(
            v,
            &[
                "bridge-voter",
                "reference-oracle-publisher",
                "outcome-voter",
                "visor",
            ],
        )),
    }
}

fn main() {
    std::hint::black_box((
        json_nonce as fn(&[u8]) -> Result<(), serde_json::Error>,
        serde_json::Error::unknown_field as fn(&str, &'static [&'static str]) -> serde_json::Error,
    ));
    std::hint::black_box((
        role as fn(&str) -> Result<u8, serde_json::Error>,
        serde_json::Error::unknown_variant
            as fn(&str, &'static [&'static str]) -> serde_json::Error,
    ));
    std::hint::black_box((
        nonce_str as fn(&str) -> Result<(), Error>,
        nonce_bytes as fn(&[u8]) -> Result<(), Error>,
        Error::unknown_field as fn(&str, &'static [&'static str]) -> Error,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_key() {
        assert!(nonce_str("nonce").is_ok());
        assert!(nonce_bytes(b"nonce").is_ok());
        assert!(json_nonce(b"nonce").is_ok());
        assert!(json_nonce(b"nonc\xff").is_err());
        for value in ["", "nonc", "Nonce", "noncE", "nonce\0"] {
            let error = nonce_str(value).unwrap_err().to_string();
            assert!(error.contains("unknown field"));
            assert!(error.contains("expected `nonce`"));
            assert_eq!(
                error,
                nonce_bytes(value.as_bytes()).unwrap_err().to_string()
            );
        }
        assert!(nonce_bytes(b"nonc\xff").is_err());
    }
}

#[test]
fn variant_tags() {
    for (n, name) in [
        "bridge-voter",
        "reference-oracle-publisher",
        "outcome-voter",
        "visor",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(role(name).unwrap(), n as u8);
        assert!(role(&name.to_uppercase()).is_err());
    }
    for bad in [
        "",
        "visorr",
        "reference-oracle-publisheR",
        "reference-oracle-publisher!",
    ] {
        assert!(role(bad)
            .unwrap_err()
            .to_string()
            .contains("unknown variant"));
    }
}
