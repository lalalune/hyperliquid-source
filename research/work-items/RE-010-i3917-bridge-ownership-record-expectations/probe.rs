// MIT. Independent bridge record schema/diagnostic witness; never links node code.
use serde::Deserialize;
#[derive(Debug, Deserialize, PartialEq)]
pub enum Event {
    Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal,
    FinalizedValidatorSetUpdate, RequestedValidatorSetUpdateEvent,
}
// H is a harness field: hash decoding is expressly outside this comparison.
#[derive(Debug, Deserialize, PartialEq)]
pub struct EthEventId<H> {
    #[serde(rename="b", alias="block_number")] pub block: u64,
    #[serde(rename="t", alias="tx_index")] pub transaction: u64,
    #[serde(rename="e", alias="event_type")] pub event: Event,
    #[serde(rename="i", alias="event_index")] pub index: u64,
    #[serde(rename="h", alias="tx_hash")] pub hash: H,
}
pub static EXPECTED: &str = "struct EthEventId with 5 elements";
#[inline(never)]
pub fn expected() -> &'static dyn serde::de::Expected { &EXPECTED }
#[inline(never)]
pub fn decode(b: &[u8]) -> Result<EthEventId<String>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
fn main() {
    std::hint::black_box(expected());
    std::hint::black_box(decode(std::hint::black_box(&[]))).ok();
}
#[cfg(test)]
mod tests {
    use super::*;
    fn string(s: &str, b: &mut Vec<u8>) {
        if s.len() < 32 { b.push(0xa0 | s.len() as u8); }
        else { b.extend([0xd9,s.len() as u8]); }
        b.extend(s.as_bytes());
    }
    #[test]
    fn sequence_short_counts_have_record_expectation() {
        let fields: [&[u8]; 5] = [&[1], &[2], b"\xa7Deposit", &[3], b"\xa0"];
        for count in 0..=5 {
            let mut b=vec![0x90+count as u8];
            for f in fields.iter().take(count) { b.extend(*f); }
            let got=decode(&b);
            if count==5 { assert_eq!(got.unwrap().event,Event::Deposit); }
            else { assert_eq!(got.unwrap_err().to_string(),format!("invalid length {count}, expected {EXPECTED}")); }
        }
    }
    #[test]
    fn aliases_duplicate_and_variant_order() {
        let names=["Deposit","InvalidatedWithdrawal","RequestedWithdrawal","FinalizedWithdrawal","FinalizedValidatorSetUpdate","RequestedValidatorSetUpdateEvent"];
        for (tag,name) in names.iter().enumerate() {
            for key in ["e","event_type"] {
                let mut b=vec![0x85,0xa1,b'b',1,0xa1,b't',2];
                string(key,&mut b);string(name,&mut b);
                b.extend([0xa1,b'i',3,0xa1,b'h',0xa0]);
                assert_eq!(decode(&b).unwrap().event as usize,tag);
                b[0]=0x86;string(if key=="e" {"event_type"} else {"e"},&mut b);string(name,&mut b);
                assert_eq!(decode(&b).unwrap_err().to_string(),"duplicate field `e`");
            }
        }
        let b=b"\x84\xa1b\x01\xa1t\x02\xa1i\x03\xa1h\xa0";
        assert_eq!(decode(b).unwrap_err().to_string(),"missing field `e`");
    }
}
