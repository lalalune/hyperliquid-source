use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    arms::retain();
    black_box(serde_json::ser::write_part::<Vec<u8>> as fn(_, _) -> _);
    black_box(std::io::Write::write_all as fn(&mut Vec<u8>, &[u8]) -> std::io::Result<()>);
    black_box(arms::spot as fn(&arms::SpotSendAction, &mut _) -> _);
    black_box(arms::asset as fn(&arms::SendAssetAction, &mut _) -> _);
    black_box(arms::agent as fn(&arms::AgentSendAssetAction, &mut _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
mod arms {
    use super::*;
    use node115_alt_trading_action_serialize::types::{Chain, Nonce, Text, U256};
    type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::CompactFormatter>;
    #[allow(dead_code)]
    struct Tagged<'a, 'b> {
        ty: &'static str,
        variant: &'static str,
        key: &'static str,
        value: &'static str,
        delegate: &'a mut Compact<'b>,
    }
    impl<'a, 'b> Tagged<'a, 'b> {
        #[inline(never)]
        fn serialize_struct(
            self,
            name: &'static str,
            len: usize,
        ) -> serde_json::Result<
            serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>,
        > {
            use serde::{ser::SerializeStruct, Serializer};
            let mut m = self.delegate.serialize_struct(name, len + 1)?;
            m.serialize_field(self.key, self.value)?;
            Ok(m)
        }
    }
    pub fn retain() {
        type M<'a, 'b> =
            serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>;

        black_box(M::entry::<Text> as fn(_, _, _) -> _);
        black_box(M::entry::<Nonce> as fn(_, _, _) -> _);
        black_box(M::entry::<Chain> as fn(_, _, _) -> _);
        black_box(M::entry::<U256> as fn(_, _, _) -> _);
        black_box(Tagged::serialize_struct as fn(_, _, _) -> _);
    }
    pub struct SpotSendAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: Text,
        pub token: Text,
        pub amount: Text,
        pub time: Nonce,
    }
    pub fn spot(a: &SpotSendAction, w: &mut Compact) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: "SpotSend",
            key: "type",
            value: "spotSend",
            delegate: w,
        })
    }
    impl SpotSendAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("SpotSendAction", 6)?;
            m.outlined("signatureChainId", &self.signature_chain_id)?;
            m.outlined("hyperliquidChain", &self.hyperliquid_chain)?;
            m.outlined("destination", &self.destination)?;
            m.outlined("token", &self.token)?;
            m.outlined("amount", &self.amount)?;
            m.outlined("time", &self.time)?;
            m.end()
        }
    }
    pub struct SendAssetAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: Text,
        pub source_dex: Text,
        pub destination_dex: Text,
        pub token: Text,
        pub amount: Text,
        pub from_sub_account: Text,
        pub nonce: Nonce,
    }
    pub fn asset(a: &SendAssetAction, w: &mut Compact) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: "SendAsset",
            key: "type",
            value: "sendAsset",
            delegate: w,
        })
    }
    impl SendAssetAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("SendAssetAction", 9)?;
            m.outlined("signatureChainId", &self.signature_chain_id)?;
            m.outlined("hyperliquidChain", &self.hyperliquid_chain)?;
            m.outlined("destination", &self.destination)?;
            m.outlined("sourceDex", &self.source_dex)?;
            m.outlined("destinationDex", &self.destination_dex)?;
            m.outlined("token", &self.token)?;
            m.outlined("amount", &self.amount)?;
            m.outlined("fromSubAccount", &self.from_sub_account)?;
            m.outlined("nonce", &self.nonce)?;
            m.end()
        }
    }
    pub struct AgentSendAssetAction {
        pub destination: Text,
        pub source_dex: Text,
        pub destination_dex: Text,
        pub token: Text,
        pub amount: Text,
        pub from_sub_account: Text,
        pub nonce: Nonce,
    }
    pub fn agent(a: &AgentSendAssetAction, w: &mut Compact) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: "AgentSendAsset",
            key: "type",
            value: "agentSendAsset",
            delegate: w,
        })
    }
    impl AgentSendAssetAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("AgentSendAssetAction", 7)?;
            m.outlined("destination", &self.destination)?;
            m.outlined("sourceDex", &self.source_dex)?;
            m.outlined("destinationDex", &self.destination_dex)?;
            m.outlined("token", &self.token)?;
            m.outlined("amount", &self.amount)?;
            m.outlined("fromSubAccount", &self.from_sub_account)?;
            m.outlined("nonce", &self.nonce)?;
            m.end()
        }
    }
}
