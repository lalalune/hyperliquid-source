//! The additional four L1 bodies in RE-005-node115-reference-actions.
use super::{Address, ContainerMode, Decode, LengthOverflow, Reader, WriteValue, Writer};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiquidatorAssets {
    pub liquidator: Address,
    pub assets: Vec<u32>,
}

impl Decode<'_> for LiquidatorAssets {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.expect(0x92)?;
        Some(Self {
            liquidator: Address::read(r)?,
            assets: Vec::read(r)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiquidationRequest {
    Isolated {
        asset: u32,
    },
    Cross {
        liquidator_to_assets: Option<Vec<LiquidatorAssets>>,
    },
}

impl WriteValue for &LiquidationRequest {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.bytes.push(0x81);
        match self {
            LiquidationRequest::Isolated { asset } => {
                "Isolated".write(w)?;
                w.structure(1);
                w.entry("asset", *asset)?;
            }
            LiquidationRequest::Cross {
                liquidator_to_assets,
            } => {
                "Cross".write(w)?;
                w.structure(1);
                w.key("liquidator_to_assets")?;
                if let Some(values) = liquidator_to_assets {
                    w.array(values.len())?;
                    for value in values {
                        w.array(2)?;
                        value.liquidator.write(w)?;
                        value.assets.as_slice().write(w)?;
                    }
                } else {
                    w.bytes.push(0xc0);
                }
            }
        }
        Ok(())
    }
}

impl Decode<'_> for LiquidationRequest {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.expect(0x81)?;
        let key = <&str>::read(r)?;
        if r.structure()? != 1 {
            return None;
        }
        match key {
            "Isolated" => Some(Self::Isolated {
                asset: r.field("asset")?,
            }),
            "Cross" => Some(Self::Cross {
                liquidator_to_assets: r.field("liquidator_to_assets")?,
            }),
            _ => None,
        }
    }
}

impl WriteValue for Ipv4Addr {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.bytes.push(0x81);
        "Ip".write(w)?;
        self.to_string().as_str().write(w)
    }
}
impl Decode<'_> for Ipv4Addr {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.expect(0x81)?;
        if <&str>::read(r)? != "Ip" {
            return None;
        }
        <&str>::read(r)?.parse().ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorRegistration<'a> {
    pub node_ip: Ipv4Addr,
    pub name: &'a str,
    pub description: &'a str,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: Address,
}
impl WriteValue for ValidatorRegistration<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(6);
        w.entry("node_ip", self.node_ip)?;
        w.entry("name", self.name)?;
        w.entry("description", self.description)?;
        w.entry("delegations_disabled", self.delegations_disabled)?;
        w.entry("commission_bps", self.commission_bps)?;
        w.entry("signer", self.signer)
    }
}
impl<'a> Decode<'a> for ValidatorRegistration<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if r.structure()? != 6 {
            return None;
        }
        Some(Self {
            node_ip: r.field("node_ip")?,
            name: r.field("name")?,
            description: r.field("description")?,
            delegations_disabled: r.field("delegations_disabled")?,
            commission_bps: r.field("commission_bps")?,
            signer: r.field("signer")?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CValidator<'a> {
    Register {
        profile: ValidatorRegistration<'a>,
        unjailed: bool,
        initial_wei: u64,
    },
    Unregister,
    ChangeProfile {
        node_ip: Option<Ipv4Addr>,
        name: Option<&'a str>,
        description: Option<&'a str>,
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<u64>,
        signer: Option<Address>,
    },
}
impl<'a> CValidator<'a> {
    pub(super) fn write_child(
        self,
        w: &mut Writer,
        mode: ContainerMode,
    ) -> Result<(), LengthOverflow> {
        match self {
            Self::Register {
                profile,
                unjailed,
                initial_wei,
            } => {
                w.tagged_child("register", mode, 3)?;
                w.entry("profile", profile)?;
                w.entry("unjailed", unjailed)?;
                w.entry("initial_wei", initial_wei)
            }
            Self::Unregister => w.tagged_child("unregister", mode, 0),
            Self::ChangeProfile {
                node_ip,
                name,
                description,
                unjailed,
                disable_delegations,
                commission_bps,
                signer,
            } => {
                w.tagged_child("changeProfile", mode, 7)?;
                w.entry("node_ip", node_ip)?;
                w.entry("name", name)?;
                w.entry("description", description)?;
                w.entry("unjailed", unjailed)?;
                w.entry("disable_delegations", disable_delegations)?;
                w.entry("commission_bps", commission_bps)?;
                w.entry("signer", signer)
            }
        }
    }
    pub(super) fn read_child(r: &mut Reader<'a>, key: &str, count: u8) -> Option<Self> {
        match (key, count) {
            ("register", 3) => Some(Self::Register {
                profile: r.field("profile")?,
                unjailed: r.field("unjailed")?,
                initial_wei: r.field("initial_wei")?,
            }),
            ("unregister", 0) => Some(Self::Unregister),
            ("changeProfile", 7) => Some(Self::ChangeProfile {
                node_ip: r.field("node_ip")?,
                name: r.field("name")?,
                description: r.field("description")?,
                unjailed: r.field("unjailed")?,
                disable_delegations: r.field("disable_delegations")?,
                commission_bps: r.field("commission_bps")?,
                signer: r.field("signer")?,
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PricePair<'a>(pub &'a str, pub &'a str);

impl WriteValue for PricePair<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.array(2)?;
        self.0.write(w)?;
        self.1.write(w)
    }
}
impl<'a> Decode<'a> for PricePair<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.expect(0x92)?;
        Some(Self(<&str>::read(r)?, <&str>::read(r)?))
    }
}

/// A `pxs` element of SetGlobalAction. Either half can be nil.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalPxs<'a>(pub Option<&'a str>, pub Option<&'a str>);

impl WriteValue for GlobalPxs<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.array(2)?;
        self.0.write(w)?;
        self.1.write(w)
    }
}
impl<'a> Decode<'a> for GlobalPxs<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.expect(0x92)?;
        Some(Self(Decode::read(r)?, Decode::read(r)?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalarUpdates<'a> {
    pub usdt_usdc_px: Option<&'a str>,
    pub native_px: Option<&'a str>,
}
impl WriteValue for ScalarUpdates<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(2);
        w.entry("usdtUsdcPx", self.usdt_usdc_px)?;
        w.entry("nativePx", self.native_px)
    }
}
impl<'a> Decode<'a> for ScalarUpdates<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if r.structure()? != 2 {
            return None;
        }
        Self::fields(r)
    }
}
impl<'a> ScalarUpdates<'a> {
    pub(super) fn fields(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            usdt_usdc_px: r.field("usdtUsdcPx")?,
            native_px: r.field("nativePx")?,
        })
    }
}
