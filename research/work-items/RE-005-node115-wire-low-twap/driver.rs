#[path = "../../../research/work-items/RE-004-node115-wire-qty-decimal-string/harness/l1/src/lib.rs"]
mod quantity;
use node115_alt_trading_action_serialize::{payloads::*, Action};
use serde::Serialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod twap {
    use node115_alt_trading_action_serialize::types::{Index, Twap, TwapDetailsWire};
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct TwapOrderAction {
        #[serde(serialize_with = "fields")]
        pub twap: Twap,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub details: Option<TwapDetailsWire>,
    }
    #[derive(Serialize)]
    // Separate boolean keys keep the field writer generic. No target schema claim.
    pub struct Flags {
        pub enabled: bool,
        pub reduce_only: bool,
        pub randomize: bool,
        pub active: bool,
        pub flag: bool,
        pub value: bool,
        pub other: bool,
    }
    #[derive(Serialize)]
    struct Wire {
        a: u32,
        b: bool,
        s: String,
        r: bool,
        m: Index,
        t: bool,
    }
    #[inline(always)]
    fn fields<S: serde::Serializer>(x: &Twap, s: S) -> Result<S::Ok, S::Error> {
        let Twap {
            asset: a,
            is_buy: b,
            sz,
            reduce_only: r,
            minutes,
            randomize: t,
        } = x.clone();
        Wire {
            a,
            b,
            s: super::quantity::wire_qty_to_string(sz),
            r,
            m: Index(minutes),
            t,
        }
        .serialize(s)
    }
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Update {
    TwapOrder(twap::TwapOrderAction),
    Cancel(CancelAction),
    BatchModify(BatchModifyAction),
}
fn encode(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn update(a: &Update) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn flags(f: &twap::Flags) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(f)
}
fn main() {
    std::hint::black_box(flags as fn(&_) -> _);
    std::hint::black_box(update as fn(&_) -> _);
    std::hint::black_box(encode as fn(&_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_alt_trading_action_serialize::types::{Twap, TwapDetailsWire};

    fn sample(
        asset: u32,
        sz: u64,
        minutes: u64,
        is_buy: bool,
        reduce_only: bool,
        randomize: bool,
        details: Option<TwapDetailsWire>,
    ) -> Vec<u8> {
        update(&Update::TwapOrder(twap::TwapOrderAction {
            twap: Twap {
                asset,
                sz,
                minutes,
                is_buy,
                reduce_only,
                randomize,
            },
            details,
        }))
        .unwrap()
    }

    #[test]
    fn signing_writer_vectors() {
        // RE-005-node115-twap-order-signing-writer, before nonce or other suffixes.
        for (a,sz,m,b,r,t,hex) in [
            (7,123456789,42,true,false,true,"82a474797065a9747761704f72646572a47477617086a16107a162c3a173aa312e3233343536373839a172c2a16d2aa174c3"),
            (0,0,0,false,false,false,"82a474797065a9747761704f72646572a47477617086a16100a162c2a173a130a172c2a16d00a174c2"),
            (u32::MAX,i64::MAX as u64,1u64<<32,true,true,true,"82a474797065a9747761704f72646572a47477617086a161ceffffffffa162c3a173b439323233333732303336382e3534373735383037a172c3a16dcf0000000100000000a174c3"),
        ]{
            let bytes=sample(a,sz,m,b,r,t,None);
            assert_eq!(bytes.iter().map(|x|format!("{x:02x}")).collect::<String>(),hex);
        }
    }

    #[test]
    fn present_empty_details() {
        let bytes = sample(
            0,
            0,
            0,
            false,
            false,
            false,
            Some(TwapDetailsWire { t: None, s: None }),
        );
        assert_eq!(bytes[0], 0x83);
        assert!(bytes.ends_with(b"\xa7details\x82\xa1t\xc0\xa1s\xc0"));
    }
}
