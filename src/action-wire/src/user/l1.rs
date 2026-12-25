//! Ordered scalar payloads selected by the L1 signing dispatcher. See the
//! RE-005-node115-l1-action-bodies layout and mutation records.
use super::{
    msgpack::Writer, named::Reader, AbstractionKind, AgentSendAsset, ContainerMode, DataMode,
    EnvelopeError, Field, LengthOverflow, MultiSigPayload,
};
use crate::{
    recover, rmp_signable,
    variants::{ActionVariantInfo, ACTION_VARIANTS},
    ActionContext, Address,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BorrowLendOperation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aqav2Role {
    Technical,
    Treasury,
}

// A trailing field preceded by "omit" is absent when None. Ordinary
// Option fields retain their position and write nil. The compact writer
// still emits maps for the three unit-struct arms at 0x2610750.
macro_rules! l1_actions {
    ($($name:ident ($index:literal) {
        $($field:ident : $ty:ty => $key:literal,)*
        $(; omit $opt:ident : $opt_ty:ty => $opt_key:literal)?
    })+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum L1Action<'a> {
            $($name { $($field: $ty,)* $($opt: Option<$opt_ty>)? }),+
        }

        impl<'a> L1Action<'a> {
            pub(super) const fn supports(index: usize) -> bool {
                matches!(index, $($index)|+)
            }

            pub const fn variant(&self) -> &'static ActionVariantInfo {
                match self { $(Self::$name { .. } => &ACTION_VARIANTS[$index]),+ }
            }

            pub fn encode(&self, mode: ContainerMode) -> Result<Vec<u8>, LengthOverflow> {
                let variant = self.variant();
                let mut w = Writer::action(mode, variant)?;
                match *self {
                    $(Self::$name { $($field,)* $($opt)? } => {
                        $(w.column($key, $field)?;)*
                        $(if let Some(value) = $opt { w.column($opt_key, value)?; })?
                    }),+
                }
                Ok(w.bytes)
            }

            pub(super) fn read(index: usize, reader: &mut Reader<'a>, bytes: &[u8]) -> Option<Self> {
                let result = match index {
                    $($index => Self::$name {
                        $($field: reader.field($key)?,)*
                        $($opt: if reader.done() { None } else { Some(reader.field($opt_key)?) })?
                    }),+,
                    _ => return None,
                };
                (reader.done() && result.encode(reader.mode).ok()? == bytes).then_some(result)
            }
        }
    }
}

l1_actions! {
    Noop(0) {}
    ClaimRewards(5) {}
    CreateSubAccount(6) { name: &'a str => "name", }
    CreateVault(7) {
        name: &'a str => "name",
        description: &'a str => "description",
        initial_usd: u64 => "initialUsd",
        nonce: u64 => "nonce",
        ; omit max_usdc_fee: u64 => "maxUsdcFee"
    }
    RegisterReferrer(15) { code: &'a str => "code", }
    ScheduleCancel(18) { ; omit time: u64 => "time" }
    SetDisplayName(19) { display_name: &'a str => "displayName", }
    ValidatorL1Stream(22) { risk_free_rate: &'a str => "riskFreeRate", }
    ValidatorL1Status(23) { v: Option<Address> => "v", }
    SetReferrer(26) { code: &'a str => "code", }
    SubAccountModify(31) {
        sub_account_user: Address => "subAccountUser",
        name: Option<&'a str> => "name",
    }
    SubAccountTransfer(32) {
        sub_account_user: Address => "subAccountUser",
        is_deposit: bool => "isDeposit",
        usd: u64 => "usd",
    }
    SubAccountSpotTransfer(33) {
        sub_account_user: Address => "subAccountUser",
        is_deposit: bool => "isDeposit",
        token: &'a str => "token",
        amount: &'a str => "amount",
    }
    TwapCancel(35) { asset: u32 => "a", twap_id: u64 => "t", }
    UpdateIsolatedMargin(37) {
        asset: u32 => "asset",
        is_buy: bool => "isBuy",
        ntli: i64 => "ntli",
    }
    TopUpStrictIsolatedMargin(38) { asset: u32 => "asset", leverage: &'a str => "leverage", }
    UpdateUserLeverage(39) {
        asset: u32 => "asset",
        is_cross: bool => "isCross",
        leverage: u32 => "leverage",
    }
    VaultDistribute(42) { vault_address: Address => "vaultAddress", usd: u64 => "usd", }
    VaultModify(43) {
        vault_address: Address => "vaultAddress",
        allow_deposits: Option<bool> => "allowDeposits",
        always_close_on_withdraw: Option<bool> => "alwaysCloseOnWithdraw",
    }
    VaultTransfer(44) {
        vault_address: Address => "vaultAddress",
        is_deposit: bool => "isDeposit",
        usd: u64 => "usd",
    }
    VoteEthFinalizedWithdrawal(47) {
        user: Address => "user",
        destination: Address => "destination",
        nonce: u64 => "nonce",
        usd: u64 => "usd",
        eth_tx_hash: [u8;32] => "ethTxHash",
    }
    StartFeeTrial(55) {
        perp_add_base_rate: &'a str => "perpAddBaseRate",
        perp_cross_base_rate: &'a str => "perpCrossBaseRate",
        spot_add_base_rate: &'a str => "spotAddBaseRate",
        spot_cross_base_rate: &'a str => "spotCrossBaseRate",
    }
    SystemBole(56) {
        operation: BorrowLendOperation => "operation",
        token: u64 => "token",
        wei: Option<u64> => "wei",
    }
    SystemSpotSend(57) { destination: Address => "destination", token: u64 => "token", wei: u64 => "wei", }
    DeployerSendToEvmForFrozenUser(58) { frozen_user: Address => "frozenUser", token: u64 => "token", }
    SystemUsdClassTransfer(59) { ntl: u64 => "ntl", to_perp: bool => "toPerp", }
    ReassessFees(64) {}
    EvmUserModify(65) { using_big_blocks: Option<bool> => "usingBigBlocks", }
    ReserveRequestWeight(66) {
        weight: u64 => "weight",
        ; omit destination: Address => "destination"
    }
    SystemApproveBuilderFee(70) { max_fee_rate: u64 => "maxFeeRate", builder: Address => "builder", }
    SystemSendAsset(71) {
        destination: Address => "destination",
        from_sub_account: Option<Address> => "fromSubAccount",
        source_dex_or_spot: Option<u64> => "sourceDexOrSpot",
        destination_dex_or_spot: Option<u64> => "destinationDexOrSpot",
        token: u64 => "token",
        wei: u64 => "wei",
    }
    AgentEnableDexAbstraction(72) {}
    Bole(74) {
        operation: BorrowLendOperation => "operation",
        token: u64 => "token",
        amount: Option<&'a str> => "amount",
    }
    AgentSetAbstraction(78) { abstraction: AbstractionKind => "abstraction", }
    GossipPriorityBid(80) { slot_id: u64 => "slotId", ip: &'a str => "ip", max_gas: Option<u64> => "maxGas", }
    AgentSendAsset(81) {
        destination: &'a str => "destination",
        source_dex: &'a str => "sourceDex",
        destination_dex: &'a str => "destinationDex",
        token: &'a str => "token",
        amount: &'a str => "amount",
        from_sub_account: &'a str => "fromSubAccount",
        nonce: u64 => "nonce",
    }
    Hip3LiquidatorTransfer(82) { dex: &'a str => "dex", ntl: u64 => "ntl", is_deposit: bool => "isDeposit", }
    AuthorizeAqav2Role(84) { token: u64 => "token", role: Aqav2Role => "role", }
    CDeposit2(91) { wei: u64 => "wei", }
}

impl<'a> From<AgentSendAsset<'a>> for L1Action<'a> {
    fn from(a: AgentSendAsset<'a>) -> Self {
        Self::AgentSendAsset {
            destination: a.destination,
            source_dex: a.source_dex,
            destination_dex: a.destination_dex,
            token: a.token,
            amount: a.amount,
            from_sub_account: a.from_sub_account,
            nonce: a.nonce,
        }
    }
}

impl<'a> L1Action<'a> {
    /// Read one canonical scalar action from either serializer mode.
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::body(bytes, None);
        let (variant, _) = r.header()?;
        Self::read(variant.index, &mut r, bytes)
    }

    /// Compact inputs must first be serialized as named maps for signing.
    pub fn signing_digest(
        &self,
        context: &ActionContext,
        payload: Option<MultiSigPayload>,
    ) -> Result<[u8; 32], EnvelopeError> {
        if let Self::AgentSendAsset { nonce, .. } = self {
            if payload.is_none() && *nonce != context.nonce {
                return Err(EnvelopeError::NonceMismatch);
            }
        }
        let map = self
            .encode(ContainerMode::Map)
            .map_err(EnvelopeError::Length)?;
        let wrapped = payload.map(|p| p.encode_l1(&map));
        Ok(rmp_signable::signing_digest(
            context.chain,
            wrapped.as_deref().unwrap_or(&map),
            context.nonce,
            context.vault_address,
            context.expires_after,
        ))
    }

    pub fn recover_signer(
        &self,
        context: &ActionContext,
        curve: &impl recover::Secp256k1,
        signature: &[u8; 65],
        payload: Option<MultiSigPayload>,
    ) -> Result<Address, EnvelopeError> {
        let digest = self.signing_digest(context, payload)?;
        recover::recover_address(curve, signature, &digest).map_err(EnvelopeError::Recovery)
    }
}

pub(super) trait WriteValue {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow>;
}

impl Writer {
    pub(super) fn action(
        mode: ContainerMode,
        variant: &ActionVariantInfo,
    ) -> Result<Self, LengthOverflow> {
        let mode = if matches!(variant.index, 0 | 5 | 72) {
            ContainerMode::Map
        } else {
            mode
        };
        let header = if mode == ContainerMode::Map {
            0x80
        } else {
            0x90
        };
        let mut out = Self {
            bytes: vec![header],
            mode,
        };
        out.column("type", variant.wire_name)?;
        Ok(out)
    }

    pub(super) fn column(
        &mut self,
        key: &str,
        value: impl WriteValue,
    ) -> Result<(), LengthOverflow> {
        // All selected schemas fit fixarray and fixmap, including the tag.
        self.bytes[0] += 1;
        self.entry(key, value)
    }

    pub(super) fn structure(&mut self, fields: u8) {
        debug_assert!(fields < 16);
        self.bytes.push(
            if self.mode == ContainerMode::Map {
                0x80
            } else {
                0x90
            } | fields,
        );
    }

    pub(super) fn entry(
        &mut self,
        key: &str,
        value: impl WriteValue,
    ) -> Result<(), LengthOverflow> {
        self.key(key)?;
        value.write(self)
    }
}

impl<T: WriteValue> WriteValue for Option<T> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        if let Some(value) = self {
            return value.write(w);
        }
        w.bytes.push(0xc0);
        Ok(())
    }
}

macro_rules! write_field {
    ($($ty:ty => $kind:ident),+) => {
        $(impl WriteValue for $ty {
            fn write(self, w:&mut Writer)->Result<(),LengthOverflow> {
                w.value(Field::$kind(self),DataMode::Binary)
            }
        })+
    }
}

write_field!(&str => Text, Address => Address, [u8;32] => Id, u32 => Uint32,
             u64 => Uint64, bool => Bool, AbstractionKind => Abstraction);

impl WriteValue for i64 {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        let (marker, width) = match self {
            0.. => return (self as u64).write(w),
            -32..=-1 => {
                w.bytes.push(self as u8);
                return Ok(());
            }
            -128..=-33 => (0xd0, 1),
            -32768..=-129 => (0xd1, 2),
            -2147483648..=-32769 => (0xd2, 4),
            _ => (0xd3, 8),
        };
        w.bytes.push(marker);
        w.bytes.extend_from_slice(&self.to_be_bytes()[8 - width..]);
        Ok(())
    }
}

impl WriteValue for BorrowLendOperation {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        match self {
            Self::Borrow => "borrow",
            Self::Supply => "supply",
            Self::Repay => "repay",
            Self::Withdraw => "withdraw",
        }
        .write(w)
    }
}

impl WriteValue for Aqav2Role {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        match self {
            Self::Technical => "technical",
            Self::Treasury => "treasury",
        }
        .write(w)
    }
}
