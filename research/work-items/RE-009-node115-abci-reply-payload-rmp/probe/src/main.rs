//! Independent probe of the #115 exchange replies inside an ABCI result.
//! Only the two instantiations of Inner::serialize are candidates.
#![forbid(unsafe_code)]

use serde::Serialize;

mod exchange {
    use serde::{Serialize, Serializer};

    // A newtype keeps separate field writers for the two 20-byte variants.
    // Their payload bytes have the same format. The original type names are unknown.
    #[derive(Serialize)]
    pub struct Address(pub H160);

    macro_rules! hex_word {
        ($name:ident, $n:literal) => {
            pub struct $name(pub [u8; $n]);
            impl Serialize for $name {
                #[inline]
                fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    impl_serde::serialize::serialize_raw(&mut [0; 2 + 2 * $n], &self.0, s)
                }
            }
        };
    }
    hex_word!(H160, 20);
    hex_word!(H256, 32);

    // Payload shapes follow the #115 nested writers. Filled/resting values
    // are layout probes, not claims about the price, size or client ID codecs.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum OrderStatus {
        Filled {
            total_sz: f64,
            avg_px: f64,
            oid: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            cloid: Option<[u8; 16]>,
        },
        Resting {
            oid: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            cloid: Option<[u8; 16]>,
        },
        WaitingForFill,
        WaitingForTrigger,
        Error(String),
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum CancelStatus {
        Success,
        Error(String),
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum TwapStatus {
        Running { twap_id: u64 },
        Error(String),
    }

    #[derive(Serialize)]
    pub struct OrderData {
        pub statuses: Vec<OrderStatus>,
    }
    #[derive(Serialize)]
    pub struct CancelData {
        pub statuses: Vec<CancelStatus>,
    }
    #[derive(Serialize)]
    pub struct TwapOrder {
        pub status: TwapStatus,
    }
    #[derive(Serialize)]
    pub struct TwapCancel {
        pub status: CancelStatus,
    }
    #[derive(Serialize)]
    pub struct TrailingStop {
        pub oid: u64,
    }
}

pub mod reply {
    use crate::exchange::*;
    use serde::{ser::SerializeStruct, Serialize, Serializer};

    #[derive(Serialize)]
    pub struct Id {
        pub height: u64,
        pub tx_index: u64,
    }

    pub struct Delayed {
        pub delayed_until: u64,
        pub id: Id,
    }

    #[inline(never)]
    fn write_id<S: SerializeStruct>(seq: &mut S, id: &Id) -> Result<(), S::Error> {
        seq.serialize_field("id", id)
    }

    impl Serialize for Delayed {
        #[inline]
        fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
            let mut fields = out.serialize_struct("Delayed", 2)?;
            fields.serialize_field("delayedUntil", &self.delayed_until)?;
            write_id(&mut fields, &self.id)?;
            fields.end()
        }
    }

    // The two signed-displacement tables at 0x914e20 and 0x914e5c
    // determine this order, including the unit variant at index 14.
    #[derive(Serialize)]
    #[serde(tag = "type", content = "data", rename_all = "camelCase")]
    pub enum Inner {
        Order(OrderData),
        Cancel(CancelData),
        CreateVault(H160),
        Liquidation(Vec<u64>),
        TwapOrder(TwapOrder),
        TwapCancel(TwapCancel),
        TrailingStop(TrailingStop),
        CreateSubAccount(Address),
        Token(u64),
        Spot(u64),
        ValidatorVote(bool),
        GovernanceProposal(H256),
        SetGlobal(Vec<String>),
        Delayed(Delayed),
        Default,
    }

    // Build context only. The bool field writer has other users in #115
    // and accepts a key and length. Keep that same generic call boundary.
    #[derive(Serialize)]
    pub struct OtherBoolKeys {
        a: bool,
        b: bool,
        c: bool,
        d: bool,
        e: bool,
        f: bool,
        g: bool,
        h: bool,
    }
}

pub mod envelope {
    use crate::reply::Inner;
    use serde::Serialize;

    #[derive(Serialize)]
    #[serde(tag = "status", content = "response", rename_all = "lowercase")]
    pub enum Response {
        Ok(Inner),
        Err(String),
    }
}

fn buffered<T: Serialize>(input: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut out = rmp_serde::Serializer::new(Vec::new());
    input.serialize(&mut out)?;
    Ok(out.into_inner())
}

fn main() {
    // Keep both real rmp-serde output types reachable through the envelope.
    use envelope::Response;
    use std::hint::black_box;
    type Other = Vec<reply::OtherBoolKeys>;
    black_box(buffered::<Response> as *const ());
    black_box(rmp_serde::to_vec::<Response> as *const ());
    black_box(rmp_serde::to_vec_named::<Response> as *const ());
    black_box(buffered::<Other> as *const ());
    black_box(rmp_serde::to_vec::<Other> as *const ());
}

#[cfg(test)]
mod tests;
