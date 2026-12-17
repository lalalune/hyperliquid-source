//! Clean-room model of the MultiSigVecData decoder field that node 115 reads with serde_bytes.
//! MIT licensed. Only the field type and the deserializer matter to the compared helper; the other
//! field types are stand-ins.
use serde::Deserialize;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }

#[derive(Deserialize)]
pub struct MultiSigVecData {
    pub signature_chain_id: [u64; 4],
    pub multi_sig_user: [u8; 20],
    pub signatures: Vec<Signature>,
    pub outer_signer: [u8; 20],
    #[serde(with = "serde_bytes")]
    pub inner_custom_vec: Vec<u8>,
}

#[inline(never)]
pub fn decode(b: &[u8]) -> Option<MultiSigVecData> { rmp_serde::from_slice(b).ok() }

fn main() {
    let v: Vec<u8> = std::env::args().flat_map(|a| a.into_bytes()).collect();
    let n = decode(&v).map(|d| d.inner_custom_vec.len() + d.signatures.len()).unwrap_or(0);
    std::process::exit(n as i32);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(as_map: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if as_map { rmp::encode::write_map_len(&mut out, 5).unwrap(); } else { rmp::encode::write_array_len(&mut out, 5).unwrap(); }
        let key = |out: &mut Vec<u8>, k: &str| if as_map { rmp::encode::write_str(out, k).unwrap(); };
        key(&mut out, "signature_chain_id");
        rmp::encode::write_array_len(&mut out, 4).unwrap();
        for x in [1u64, 2, 3, 4] { rmp::encode::write_uint(&mut out, x).unwrap(); }
        key(&mut out, "multi_sig_user");
        rmp::encode::write_array_len(&mut out, 20).unwrap();
        for x in 0..20u64 { rmp::encode::write_uint(&mut out, x).unwrap(); }
        key(&mut out, "signatures");
        rmp::encode::write_array_len(&mut out, 0).unwrap();
        key(&mut out, "outer_signer");
        rmp::encode::write_array_len(&mut out, 20).unwrap();
        for x in 0..20u64 { rmp::encode::write_uint(&mut out, 7 * x).unwrap(); }
        key(&mut out, "inner_custom_vec");
        rmp::encode::write_bin(&mut out, b"inner action").unwrap();
        out
    }

    #[test]
    fn decodes_bytes_field_from_map_and_array() {
        for as_map in [true, false] {
            let d = decode(&sample(as_map)).expect("decodes");
            assert_eq!(d.inner_custom_vec, b"inner action");
            assert_eq!(d.signature_chain_id, [1, 2, 3, 4]);
            assert_eq!(d.outer_signer[3], 21);
        }
    }

    #[test]
    fn rejects_truncated_input() {
        let s = sample(true);
        assert!(decode(&s[..s.len() - 3]).is_none());
    }
}
