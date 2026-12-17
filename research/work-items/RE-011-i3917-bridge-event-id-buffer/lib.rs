use serde::{Serialize, Serializer};

#[derive(Serialize, Clone, Copy)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}
#[derive(Serialize)]
pub struct EthEventId {
    pub b: u64,
    pub t: u64,
    pub e: Event,
    pub i: u64,
    pub h: Hash,
}
pub struct Hash(pub [u8; 32]);
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_hex(&mut [0; 66], &self.0, serializer)
    }
}
#[inline(never)]
pub fn write_hex<S: Serializer>(buf: &mut [u8], data: &[u8], s: S) -> Result<S::Ok, S::Error> {
    let digits = b"0123456789abcdef";
    buf[..2].copy_from_slice(b"0x");
    for (p, &x) in buf[2..].chunks_exact_mut(2).zip(data) {
        p[0] = digits[(x >> 4) as usize];
        p[1] = digits[(x & 15) as usize];
    }
    s.serialize_str(std::str::from_utf8(buf).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_writer_event_order_and_widths() {
        // Jump table order at 0x5fd560, including the 31/32 fixstr boundary.
        for (e, name) in [
            (Event::Deposit, "Deposit"),
            (Event::InvalidatedWithdrawal, "InvalidatedWithdrawal"),
            (Event::RequestedWithdrawal, "RequestedWithdrawal"),
            (Event::FinalizedWithdrawal, "FinalizedWithdrawal"),
            (
                Event::FinalizedValidatorSetUpdate,
                "FinalizedValidatorSetUpdate",
            ),
            (
                Event::RequestedValidatorSetUpdateEvent,
                "RequestedValidatorSetUpdateEvent",
            ),
        ] {
            let id = EthEventId {
                b: 127,
                t: 128,
                e,
                i: u64::MAX,
                h: Hash([0xab; 32]),
            };
            for named in [false, true] {
                let mut want = vec![if named { 0x85 } else { 0x95 }];
                let key = |out: &mut Vec<u8>, k| {
                    if named {
                        out.extend([0xa1, k])
                    }
                };
                key(&mut want, b'b');
                want.push(127);
                key(&mut want, b't');
                want.extend([0xcc, 128]);
                key(&mut want, b'e');
                if name.len() == 32 {
                    want.extend([0xd9, 32]);
                } else {
                    want.push(0xa0 + name.len() as u8);
                }
                want.extend(name.bytes());
                key(&mut want, b'i');
                want.push(0xcf);
                want.extend([0xff; 8]);
                key(&mut want, b'h');
                want.extend([0xd9, 66, b'0', b'x']);
                want.extend("ab".repeat(32).bytes());
                let mut buf = rmp_serde::Serializer::new(Vec::new());
                let got = if named {
                    let mut buf = buf.with_struct_map();
                    id.serialize(&mut buf).unwrap();
                    buf.into_inner()
                } else {
                    id.serialize(&mut buf).unwrap();
                    buf.into_inner()
                };
                assert_eq!(got, want);
            }
        }
    }
}
