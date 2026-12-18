//! Layout of `SendToEvmWithDataAction` as the #115 clone reads it: four texts, a 32-byte chain id,
//! a `bytes::Bytes` (cloned through its vtable), two 64-bit counts, a 32-bit chain id and two one-byte enums.
//! Field names and order follow the payload struct of src/node115-alt-trading-action-deserialize.

#[derive(Clone, Copy)]
pub struct U256(pub [u64; 4]);
#[derive(Clone, Copy)]
pub enum Chain {
    Mainnet,
    Testnet,
    Local,
}
#[derive(Clone, Copy)]
pub enum AddressEncoding {
    Hex,
    Base58,
}
#[derive(Clone)]
pub struct UnvalidatedCollection<T>(pub T);
#[derive(Clone)]
pub struct UnvalidatedString(pub UnvalidatedCollection<String>);
#[derive(Clone)]
pub struct EvmBytes(pub bytes::Bytes);

#[derive(Clone)]
pub struct SendToEvmWithDataAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub token: UnvalidatedString,
    pub amount: UnvalidatedString,
    pub source_dex: UnvalidatedString,
    pub destination_recipient: UnvalidatedString,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: u32,
    pub gas_limit: u64,
    pub data: EvmBytes,
    pub nonce: u64,
}
