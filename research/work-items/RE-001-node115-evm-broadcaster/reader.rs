// MIT. DelayedAction.broadcaster, both map payloads have a named wrapper.
use alt_evm_primitives::FixedBytes;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct EvmTxHash(pub FixedBytes<32>);
#[derive(Deserialize)]
pub struct Broadcaster(pub account::Address);
#[derive(Deserialize)]
pub enum DelayedActionBroadcaster {
    Evm(EvmTxHash),
    Broadcaster(Broadcaster),
}

#[inline(never)]
pub fn decode(bytes: &[u8]) -> Result<DelayedActionBroadcaster, rmp_serde::decode::Error> {
    DelayedActionBroadcaster::deserialize(&mut rmp_serde::Deserializer::from_read_ref(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_entry_and_widths() {
        for (name, width) in [("Evm", 32), ("Broadcaster", 20)] {
            for n in 0..=33u8 {
                let mut bytes = vec![0x81, 0xa0 + name.len() as u8];
                bytes.extend(name.as_bytes());
                bytes.extend([0xc4, n]);
                bytes.extend(0..n);
                if n != width {
                    assert!(decode(&bytes).is_err());
                    continue;
                }
                let data = decode(&bytes).unwrap();
                match data {
                    DelayedActionBroadcaster::Evm(EvmTxHash(value)) => {
                        assert_eq!(name, "Evm");
                        assert!(value.0.into_iter().eq(0..32));
                    }
                    DelayedActionBroadcaster::Broadcaster(Broadcaster(account::Address(value))) => {
                        assert_eq!(name, "Broadcaster");
                        assert!(value.0.into_iter().eq(0..20));
                    }
                }
                for end in 0..bytes.len() {
                    assert!(decode(&bytes[..end]).is_err());
                }
                for header in [0x80, 0x82, 0x8f] {
                    bytes[0] = header;
                    assert!(decode(&bytes).is_err());
                }
                bytes[0] = 0x81;
                bytes[2] ^= 32;
                assert!(decode(&bytes).is_err());
            }
        }
    }
}
