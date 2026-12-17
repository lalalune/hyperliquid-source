use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupingSerde {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(u32),
}
#[no_mangle]
pub fn encode(g: &GroupingSerde, w: &mut Serializer<Vec<u8>>) -> Result<(), Error> {
    g.serialize(w)
}
#[no_mangle]
pub fn borrowed(g: &GroupingSerde, w: &mut Serializer<&mut Vec<u8>>) -> Result<(), Error> {
    g.serialize(w)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(g: GroupingSerde, expected: &[u8]) {
        let mut owned = Serializer::new(Vec::new());
        encode(&g, &mut owned).unwrap();
        assert_eq!(owned.into_inner(), expected);
        let mut buf = Vec::with_capacity(1);
        borrowed(&g, &mut Serializer::new(&mut buf)).unwrap();
        assert_eq!(buf, expected);
    }
    #[test]
    fn units() {
        check(GroupingSerde::Na, b"\xa2na");
        check(GroupingSerde::NormalTpsl, b"\xaanormalTpsl");
        check(GroupingSerde::PositionTpsl, b"\xacpositionTpsl");
    }
    #[test]
    fn unsigned_payload() {
        for (rate, bytes) in [
            (0, &[0][..]),
            (127, &[127]),
            (128, &[0xcc, 128]),
            (255, &[0xcc, 255]),
            (256, &[0xcd, 1, 0]),
            (65535, &[0xcd, 255, 255]),
            (65536, &[0xce, 0, 1, 0, 0]),
            (0x12345678, &[0xce, 0x12, 0x34, 0x56, 0x78]),
            (u32::MAX, &[0xce, 255, 255, 255, 255]),
        ] {
            let mut out = vec![0x81, 0xa1, b'p'];
            out.extend_from_slice(bytes);
            check(GroupingSerde::P(rate), &out);
        }
    }
}
