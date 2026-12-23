//! MIT. JSON model of the node's internally tagged ledger update enum.
#![allow(dead_code)]
use serde::{Serialize, Serializer};

macro_rules! text { ($($n:ident)*) => {$(
    #[derive(Clone)] pub struct $n(pub String);
    impl Serialize for $n { #[inline] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(&self.0) } }
)*} }
text!(Coin Token Dex);
pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = [0u8; 42];
        out[0] = b'0'; out[1] = b'x';
        for (i, b) in self.0.iter().enumerate() {
            out[2 + 2 * i] = b"0123456789abcdef"[(b >> 4) as usize];
            out[3 + 2 * i] = b"0123456789abcdef"[(b & 15) as usize];
        }
        s.serialize_str(core::str::from_utf8(&out).unwrap())
    }
}
/// A vault's own address type. It writes the same text; the node keeps its calls apart from the user address calls.
pub struct VaultAddress(pub Address);
impl Serialize for VaultAddress { #[inline] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) } }
/// Fixed-point amounts written as text.
pub struct Amount(pub f64);
impl Serialize for Amount {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Operation { Supply, Withdraw, Borrow, Repay }
#[derive(Serialize)]
pub struct CoinSzi { pub coin: Coin, pub szi: Amount }
#[derive(Serialize)]
pub struct GasAuctionDetails { pub token: Token, pub amount: Amount }

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum LedgerDelta {
    Withdraw { usdc: Amount, nonce: u64, fee: Amount },
    Deposit { usdc: Amount },
    WelcomeBonus { usdc: Amount },
    VaultCreate { vault: VaultAddress, usdc: Amount, fee: Amount },
    VaultDeposit { vault: VaultAddress, usdc: Amount },
    VaultWithdraw { vault: VaultAddress, user: Address, requested_usd: Amount, commission: Amount, closing_cost: Amount, basis: Amount, net_withdrawn_usd: Amount },
    VaultDistribution { vault: VaultAddress, usdc: Amount },
    VaultLeaderCommission { user: Address, usdc: Amount },
    Hip3LiquidatorDeposit { dex: Dex, amount: Amount, token: Token },
    Hip3LiquidatorWithdraw { dex: Dex, amount: Amount, token: Token },
    Liquidation { liquidated_ntl_pos: Amount, account_value: Amount, leverage_type: Dex, liquidated_positions: Vec<CoinSzi> },
    Funding { coin: Coin, usdc: Amount, szi: Amount, funding_rate: Amount, n_samples: Option<u8> },
    InternalTransfer { usdc: Amount, user: Address, destination: Address, fee: Amount },
    AccountClassTransfer { usdc: Amount, to_perp: bool },
    SubAccountTransfer { usdc: Amount, user: Address, destination: Address },
    SpotTransfer { token: Token, amount: Amount, usdc_value: Amount, user: Address, destination: Address, fee: Amount, native_token_fee: Amount, nonce: Option<u64>, fee_token: Token },
    SpotGenesis { token: Token, amount: Amount },
    RewardsClaim { amount: Amount, token: Token },
    AccountActivationGas { amount: Amount, token: Token },
    DeployGasAuction(GasAuctionDetails),
    GossipPriorityGasAuction(GasAuctionDetails),
    Send { user: Address, destination: Address, source_dex: Dex, destination_dex: Dex, token: Token, amount: Amount, usdc_value: Amount, fee: Amount, native_token_fee: Amount, nonce: u64, fee_token: Token },
    CStakingTransfer { token: Token, amount: Amount, is_deposit: bool },
    ActivateDexAbstraction { dex: Dex, token: Token, amount: Amount },
    BorrowLend { token: Token, operation: Operation, amount: Amount, interest_amount: Amount },
}

/// Other users of the shared entry writers, through the map interface so that each struct-field helper keeps one key.
pub struct Users { pub coin: Coin, pub nonce: Option<u64>, pub n_samples: Option<u8>, pub operation: Operation, pub rows: Vec<CoinSzi>, pub to: Address, pub flag: bool, pub n: u64, pub x: Amount, pub t: Token, pub d: Dex }
macro_rules! user { ($t:ident $($k:literal $f:ident)*) => {
    pub struct $t<'a>(pub &'a Users);
    impl Serialize for $t<'_> { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap; let mut m = s.serialize_map(Some(1))?; $(m.serialize_entry($k, &self.0.$f)?;)* m.end() } }
} }
user!(First "a" coin "b" nonce "c" n_samples "d" operation "e" rows "f" to "g" flag "h" n "i" x "j" t "k" d);
user!(Second "l" coin "m" nonce "n" n_samples "o" operation "p" rows "q" to "r" flag "s" n "t" x "u" t "v" d);
/// Second keys for the u64 and vault address field helpers.
#[derive(Serialize)]
pub struct Stamp { pub time: u64, pub child: VaultAddress }
