//! The 18 perpDeploy selectors, including the Star proxy at 0x28c1180.
use super::outcome::{labels, record};
use super::{
    Address, ContainerMode, Decode, LengthOverflow, PricePair, Reader, WriteValue, Writer,
};
use crate::user::orders::{Builder, Cancel, Grouping, Order};

labels!(MarginMode {
    Normal => "normal",
    NoCross => "noCross",
    StrictIsolated => "strictIsolated",
});
labels!(StarPermission {
    ModifyApproval => "modifyApproval",
    ModifyBackstopLiquidatorApproval => "modifyBackstopLiquidatorApproval",
    SetReduceOnly => "setReduceOnly",
    Cancel => "cancel",
    CancelAll => "cancelAll",
    Order => "order",
    SendAsset => "sendAsset",
    SetOracle => "setOracle",
});
labels!(DexPermission {
    RegisterAsset => "registerAsset",
    SetOracle => "setOracle",
    InsertMarginTable => "insertMarginTable",
    SetFeeRecipient => "setFeeRecipient",
    HaltTrading => "haltTrading",
    SetMarginTableIds => "setMarginTableIds",
    SetOpenInterestCaps => "setOpenInterestCaps",
    SetFundingMultipliers => "setFundingMultipliers",
    SetMarginModes => "setMarginModes",
    SetDeployerFees => "setDeployerFees",
    SetFundingInterestRates => "setFundingInterestRates",
    DisableDex => "disableDex",
    SetPerpAnnotation => "setPerpAnnotation",
    MigrateDexQuoteToken => "migrateDexQuoteToken",
    SetFundingClamps => "setFundingClamps",
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Hip3Star(StarPermission),
    Dex(DexPermission),
}
impl WriteValue for Permission {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        match self {
            Self::Dex(p) => p.write(w),
            Self::Hip3Star(p) => {
                w.bytes.push(0x81);
                "hip3Star".write(w)?;
                p.write(w)
            }
        }
    }
}
impl Decode<'_> for Permission {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.peek()? != 0x81 {
            return Some(Self::Dex(DexPermission::read(r)?));
        }
        r.expect(0x81)?;
        if <&str>::read(r)? != "hip3Star" {
            return None;
        }
        Some(Self::Hip3Star(StarPermission::read(r)?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DexSchema<'a> {
    pub full_name: &'a str,
    pub collateral_token: u64,
    pub oracle_updater: Option<Address>,
    pub is_star: bool,
}
impl WriteValue for DexSchema<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(3 + u8::from(self.is_star));
        w.entry("fullName", self.full_name)?;
        w.entry("collateralToken", self.collateral_token)?;
        w.entry("oracleUpdater", self.oracle_updater)?;
        if self.is_star {
            w.entry("isStar", true)?;
        }
        Ok(())
    }
}
impl<'a> Decode<'a> for DexSchema<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let n = r.structure()?;
        if !matches!(n, 3 | 4) {
            return None;
        }
        Some(Self {
            full_name: r.field("fullName")?,
            collateral_token: r.field("collateralToken")?,
            oracle_updater: r.field("oracleUpdater")?,
            is_star: n == 4 && r.field("isStar")?,
        })
    }
}
record!(AssetRequest<'a> {
    coin: &'a str => "coin",
    sz_decimals: u8 => "szDecimals",
    oracle_px: &'a str => "oraclePx",
    margin_table_id: u32 => "marginTableId",
    only_isolated: bool => "onlyIsolated",
});
record!(AssetRequest2<'a> {
    coin: &'a str => "coin",
    sz_decimals: u8 => "szDecimals",
    oracle_px: &'a str => "oraclePx",
    margin_table_id: u32 => "marginTableId",
    margin_mode: MarginMode => "marginMode",
});
record!(RegisterAsset<'a> {
    max_gas: Option<u64> => "maxGas",
    asset_request: AssetRequest<'a> => "assetRequest",
    dex: &'a str => "dex",
    schema: Option<DexSchema<'a>> => "schema",
});
record!(RegisterAsset2<'a> {
    max_gas: Option<u64> => "maxGas",
    asset_request: AssetRequest2<'a> => "assetRequest",
    dex: &'a str => "dex",
    schema: Option<DexSchema<'a>> => "schema",
});
impl WriteValue for &PricePair<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        (*self).write(w)
    }
}
record!(OracleUpdate<'a> {
    dex: &'a str => "dex",
    oracle_pxs: Vec<PricePair<'a>> => "oraclePxs",
    mark_pxs: Vec<Vec<PricePair<'a>>> => "markPxs",
    external_perp_pxs: Vec<PricePair<'a>> => "externalPerpPxs",
});
record!(HaltTrading<'a> {
    coin: &'a str => "coin",
    is_halted: bool => "isHalted",
});
record!(MarginTier {
    lower_bound: u64 => "lowerBound",
    max_leverage: u8 => "maxLeverage",
});
record!(MarginTable<'a> {
    description: &'a str => "description",
    margin_tiers: Vec<MarginTier> => "marginTiers",
});
record!(InsertMarginTable<'a> {
    dex: &'a str => "dex",
    margin_table: MarginTable<'a> => "marginTable",
});
record!(FeeRecipient<'a> {
    dex: &'a str => "dex",
    fee_recipient: Address => "feeRecipient",
});
record!(SubDeployer {
    variant: Permission => "variant",
    user: Address => "user",
    allowed: bool => "allowed",
});
record!(SubDeployers<'a> {
    dex: &'a str => "dex",
    sub_deployers: Vec<SubDeployer> => "subDeployers",
});
record!(PerpAnnotation<'a> {
    coin: &'a str => "coin",
    category: &'a str => "category",
    description: &'a str => "description",
    display_name: Option<&'a str> => "displayName",
    keywords: Vec<&'a str> => "keywords",
});
record!(MigrateDexQuoteToken<'a> {
    dex: &'a str => "dex",
    new_dex: &'a str => "newDex",
    schema: DexSchema<'a> => "schema",
});
record!(DeployerFee<'a> {
    scale: &'a str => "scale",
    growth_mode: bool => "growthMode",
});
record!(Star<'a> {
    dex: &'a str => "dex",
    operation: StarOperation<'a> => "operation",
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StarOperation<'a> {
    Proxy {
        user: Address,
        action: ProxyAction<'a>,
    },
    SetOracle {
        oracle_pxs: Vec<PricePair<'a>>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyAction<'a> {
    ModifyApproval(bool),
    ModifyBackstopLiquidatorApproval(bool),
    SetReduceOnly(bool),
    Cancel {
        cancels: Vec<Cancel>,
        f: bool,
    },
    CancelAll {
        assets: Option<Vec<u32>>,
    },
    Order {
        orders: Vec<Order>,
        grouping: Grouping,
        builder: Option<Builder>,
    },
    SendAsset {
        destination: Address,
        amount: &'a str,
    },
}
impl WriteValue for &StarOperation<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.bytes.push(0x81);
        match self {
            StarOperation::SetOracle { oracle_pxs } => {
                "setOracle".write(w)?;
                w.structure(1);
                w.entry("oraclePxs", oracle_pxs.as_slice())
            }
            StarOperation::Proxy { user, action } => {
                "proxy".write(w)?;
                (*user, action).write(w)
            }
        }
    }
}
impl<'a> Decode<'a> for StarOperation<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.expect(0x81)?;
        match <&str>::read(r)? {
            "setOracle" if r.structure()? == 1 => Some(Self::SetOracle {
                oracle_pxs: r.field("oraclePxs")?,
            }),
            "proxy" => {
                let (user, action) = Decode::read(r)?;
                Some(Self::Proxy { user, action })
            }
            _ => None,
        }
    }
}
impl WriteValue for &ProxyAction<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        use ProxyAction::*;
        w.bytes.push(0x81);
        match self {
            ModifyApproval(flag) => {
                "modifyApproval".write(w)?;
                flag.write(w)
            }
            ModifyBackstopLiquidatorApproval(flag) => {
                "modifyBackstopLiquidatorApproval".write(w)?;
                flag.write(w)
            }
            SetReduceOnly(flag) => {
                "setReduceOnly".write(w)?;
                flag.write(w)
            }
            Cancel { cancels, f } => {
                "cancel".write(w)?;
                w.structure(1 + u8::from(*f));
                w.entry("cancels", cancels.as_slice())?;
                if *f {
                    w.entry("f", true)?;
                }
                Ok(())
            }
            CancelAll { assets } => {
                "cancelAll".write(w)?;
                w.structure(1);
                w.entry("assets", assets.as_deref())
            }
            Order {
                orders,
                grouping,
                builder,
            } => {
                "order".write(w)?;
                w.structure(2 + u8::from(builder.is_some()));
                w.entry("orders", orders.as_slice())?;
                w.entry("grouping", *grouping)?;
                if let Some(b) = builder {
                    w.entry("builder", b)?;
                }
                Ok(())
            }
            SendAsset {
                destination,
                amount,
            } => {
                "sendAsset".write(w)?;
                w.structure(2);
                w.entry("destination", *destination)?;
                w.entry("amount", *amount)
            }
        }
    }
}
impl<'a> Decode<'a> for ProxyAction<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.expect(0x81)?;
        let name = <&str>::read(r)?;
        Some(match name {
            "modifyApproval" => Self::ModifyApproval(bool::read(r)?),
            "modifyBackstopLiquidatorApproval" => {
                Self::ModifyBackstopLiquidatorApproval(bool::read(r)?)
            }
            "setReduceOnly" => Self::SetReduceOnly(bool::read(r)?),
            "cancel" => {
                let n = r.structure()?;
                if !matches!(n, 1 | 2) {
                    return None;
                }
                Self::Cancel {
                    cancels: r.field("cancels")?,
                    f: n == 2 && r.field("f")?,
                }
            }
            "cancelAll" if r.structure()? == 1 => Self::CancelAll {
                assets: r.field("assets")?,
            },
            "order" => {
                let n = r.structure()?;
                if !matches!(n, 2 | 3) {
                    return None;
                }
                Self::Order {
                    orders: r.field("orders")?,
                    grouping: r.field("grouping")?,
                    builder: if n == 3 {
                        Some(r.field("builder")?)
                    } else {
                        None
                    },
                }
            }
            "sendAsset" if r.structure()? == 2 => Self::SendAsset {
                destination: r.field("destination")?,
                amount: r.field("amount")?,
            },
            _ => return None,
        })
    }
}

/// The outer map keeps the operation key in either mode. Scalar and
/// pair-list operations do not add a struct around the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PerpDeploy<'a> {
    RegisterAsset(RegisterAsset<'a>),
    RegisterAsset2(RegisterAsset2<'a>),
    SetOracle(OracleUpdate<'a>),
    HaltTrading(HaltTrading<'a>),
    InsertMarginTable(InsertMarginTable<'a>),
    SetFeeRecipient(FeeRecipient<'a>),
    SetMarginTableIds(Vec<(&'a str, u32)>),
    SetOpenInterestCaps(Vec<(&'a str, Option<u64>)>),
    SetFundingMultipliers(Vec<(&'a str, &'a str)>),
    SetFundingInterestRates(Vec<(&'a str, &'a str)>),
    SetFundingClamps(Vec<(&'a str, &'a str)>),
    SetSubDeployers(SubDeployers<'a>),
    SetMarginModes(Vec<(&'a str, MarginMode)>),
    SetDeployerFees(Vec<(&'a str, DeployerFee<'a>)>),
    DisableDex(&'a str),
    SetPerpAnnotation(PerpAnnotation<'a>),
    MigrateDexQuoteToken(MigrateDexQuoteToken<'a>),
    Star(Star<'a>),
}
impl<'a> PerpDeploy<'a> {
    pub(super) fn write_child(
        &self,
        w: &mut Writer,
        mode: ContainerMode,
    ) -> Result<(), LengthOverflow> {
        w.bytes[0] += 1;
        w.mode = mode;
        fn emit(w: &mut Writer, name: &str, item: impl WriteValue) -> Result<(), LengthOverflow> {
            name.write(w)?;
            item.write(w)
        }
        match self {
            Self::RegisterAsset(x) => emit(w, "registerAsset", x),
            Self::RegisterAsset2(x) => emit(w, "registerAsset2", x),
            Self::SetOracle(x) => emit(w, "setOracle", x),
            Self::HaltTrading(x) => emit(w, "haltTrading", x),
            Self::InsertMarginTable(x) => emit(w, "insertMarginTable", x),
            Self::SetFeeRecipient(x) => emit(w, "setFeeRecipient", x),
            Self::SetMarginTableIds(x) => emit(w, "setMarginTableIds", x.as_slice()),
            Self::SetOpenInterestCaps(x) => emit(w, "setOpenInterestCaps", x.as_slice()),
            Self::SetFundingMultipliers(x) => emit(w, "setFundingMultipliers", x.as_slice()),
            Self::SetFundingInterestRates(x) => emit(w, "setFundingInterestRates", x.as_slice()),
            Self::SetFundingClamps(x) => emit(w, "setFundingClamps", x.as_slice()),
            Self::SetSubDeployers(x) => emit(w, "setSubDeployers", x),
            Self::SetMarginModes(x) => emit(w, "setMarginModes", x.as_slice()),
            Self::SetDeployerFees(fees) => {
                "setDeployerFees".write(w)?;
                w.array(fees.len())?;
                for (coin, fee) in fees {
                    (*coin, fee).write(w)?;
                }
                Ok(())
            }
            Self::DisableDex(x) => emit(w, "disableDex", *x),
            Self::SetPerpAnnotation(x) => emit(w, "setPerpAnnotation", x),
            Self::MigrateDexQuoteToken(x) => emit(w, "migrateDexQuoteToken", x),
            Self::Star(x) => emit(w, "star", x),
        }
    }
    pub(super) fn read_child(r: &mut Reader<'a>, compact: bool) -> Option<Self> {
        if r.mode != ContainerMode::Map {
            return None;
        }
        let name = <&str>::read(r)?;
        if name == "setDeployerFees" {
            let mut fees = Vec::new();
            for i in 0..r.array_len()? {
                r.expect(0x92)?;
                let coin = <&str>::read(r)?;
                if i == 0 && compact && r.peek()? == 0x92 {
                    r.mode = ContainerMode::Array;
                }
                fees.push((coin, DeployerFee::read(r)?));
            }
            return Some(Self::SetDeployerFees(fees));
        }
        if compact && (0x91..=0x9f).contains(&r.peek()?) {
            r.mode = ContainerMode::Array;
        }
        Some(match name {
            "registerAsset" => Self::RegisterAsset(RegisterAsset::read(r)?),
            "registerAsset2" => Self::RegisterAsset2(RegisterAsset2::read(r)?),
            "setOracle" => Self::SetOracle(OracleUpdate::read(r)?),
            "haltTrading" => Self::HaltTrading(HaltTrading::read(r)?),
            "insertMarginTable" => Self::InsertMarginTable(InsertMarginTable::read(r)?),
            "setFeeRecipient" => Self::SetFeeRecipient(FeeRecipient::read(r)?),
            "setMarginTableIds" => Self::SetMarginTableIds(Vec::read(r)?),
            "setOpenInterestCaps" => Self::SetOpenInterestCaps(Vec::read(r)?),
            "setFundingMultipliers" => Self::SetFundingMultipliers(Vec::read(r)?),
            "setFundingInterestRates" => Self::SetFundingInterestRates(Vec::read(r)?),
            "setFundingClamps" => Self::SetFundingClamps(Vec::read(r)?),
            "setSubDeployers" => Self::SetSubDeployers(SubDeployers::read(r)?),
            "setMarginModes" => Self::SetMarginModes(Vec::read(r)?),
            "disableDex" => Self::DisableDex(<&str>::read(r)?),
            "setPerpAnnotation" => Self::SetPerpAnnotation(PerpAnnotation::read(r)?),
            "migrateDexQuoteToken" => Self::MigrateDexQuoteToken(MigrateDexQuoteToken::read(r)?),
            "star" => Self::Star(Star::read(r)?),
            _ => return None,
        })
    }
}
