use serde::{Serialize, Serializer};

pub struct Fingerprint([u8; 32]);
impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
    }
}

#[derive(Serialize)]
// Only the stride is known. The element codec is outside this comparison.
pub enum Response {
    Full(#[serde(serialize_with = "sequence")] Vec<[u64; 7]>),
    Hash(Fingerprint),
}

#[no_mangle]
pub fn response(
    value: &Response,
    writer: &mut rmp_serde::Serializer<&mut dyn std::io::Write>,
) -> Result<(), rmp_serde::encode::Error> {
    value.serialize(writer)
}

#[no_mangle]
pub fn writers<'a>() -> (
    fn(&mut &'a mut dyn std::io::Write, u32) -> Result<rmp::Marker, rmp::encode::ValueWriteError>,
    fn(&mut &'a mut dyn std::io::Write, &str) -> Result<(), rmp::encode::ValueWriteError>,
) {
    (rmp::encode::write_map_len, rmp::encode::write_str)
}

#[inline(never)]
fn sequence<S: Serializer>(items: &[[u64; 7]], s: S) -> Result<S::Ok, S::Error> {
    items.serialize(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_wire() {
        let mut output = Vec::new();
        let mut bytes = [0; 32];
        bytes[31] = 0xaf;
        response(
            &Response::Hash(Fingerprint(bytes)),
            &mut rmp_serde::Serializer::new(&mut output as &mut dyn std::io::Write),
        )
        .unwrap();
        let mut expected = b"\x81\xa4Hash\xd9\x420x".to_vec();
        expected.extend([b'0'; 62]);
        expected.extend(b"af");
        assert_eq!(output, expected);

        output.clear();
        response(
            &Response::Full(Vec::new()),
            &mut rmp_serde::Serializer::new(&mut output as &mut dyn std::io::Write),
        )
        .unwrap();
        assert_eq!(output, b"\x81\xa4Full\x90");
    }
}
