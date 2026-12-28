//! Sixteen paths through 0x28c66b0. The complete outer map is written
//! by NestedAction, even when the selected child is an array.
use super::{Address, ContainerMode, Decode, LengthOverflow, Reader, WriteValue, Writer};

impl<A: WriteValue, B: WriteValue> WriteValue for (A, B) {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.array(2)?;
        self.0.write(w)?;
        self.1.write(w)
    }
}
impl<'a, A: Decode<'a>, B: Decode<'a>> Decode<'a> for (A, B) {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.expect(0x92)?;
        Self::map_entry(r)
    }

    const PAIR: bool = true;

    fn map_entry(r: &mut Reader<'a>) -> Option<Self> {
        Some((A::read(r)?, B::read(r)?))
    }
}

impl WriteValue for u8 {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        u64::from(self).write(w)
    }
}
impl Decode<'_> for u8 {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        u8::try_from(u64::read(r)?).ok()
    }
}
impl WriteValue for i8 {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        i64::from(self).write(w)
    }
}
impl Decode<'_> for i8 {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        i8::try_from(i64::read(r)?).ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenSpec<'a> {
    pub name: &'a str,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}

impl<'a> TokenSpec<'a> {
    fn fields(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            name: r.field("name")?,
            sz_decimals: r.field("szDecimals")?,
            wei_decimals: r.field("weiDecimals")?,
        })
    }
    fn write_fields(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.entry("name", self.name)?;
        w.entry("szDecimals", self.sz_decimals)?;
        w.entry("weiDecimals", self.wei_decimals)
    }
}
impl WriteValue for TokenSpec<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(3);
        self.write_fields(w)
    }
}
impl<'a> Decode<'a> for TokenSpec<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if r.structure()? != 3 {
            return None;
        }
        Self::fields(r)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenAnnotation<'a> {
    pub category: &'a str,
    pub description: &'a str,
    pub display_name: Option<&'a str>,
    pub keywords: Vec<&'a str>,
}
impl WriteValue for &TokenAnnotation<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(4);
        w.entry("category", self.category)?;
        w.entry("description", self.description)?;
        w.entry("displayName", self.display_name)?;
        w.entry("keywords", self.keywords.as_slice())
    }
}
impl<'a> Decode<'a> for TokenAnnotation<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if r.structure()? != 4 {
            return None;
        }
        Some(Self {
            category: r.field("category")?,
            description: r.field("description")?,
            display_name: r.field("displayName")?,
            keywords: r.field("keywords")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotDeploy<'a> {
    RegisterToken(TokenSpec<'a>),
    RegisterToken2 {
        spec: TokenSpec<'a>,
        max_gas: u64,
        full_name: Option<&'a str>,
    },
    UserGenesis {
        token: u64,
        user_and_wei: Vec<(Address, &'a str)>,
        existing_token_and_wei: Vec<(u64, &'a str)>,
        blacklist_users: Option<Vec<(Address, bool)>>,
    },
    Genesis {
        token: u64,
        max_supply: &'a str,
        no_hyperliquidity: bool,
    },
    RegisterSpot {
        tokens: (u64, u64),
    },
    RegisterHyperliquidity {
        spot: u64,
        start_px: &'a str,
        order_sz: &'a str,
        n_orders: u64,
        n_seeded_levels: Option<u64>,
    },
    RequestEvmContract {
        token: u64,
        address: Address,
        evm_extra_wei_decimals: i8,
    },
    SetFullName {
        token: u64,
        full_name: &'a str,
    },
    SetTokenAnnotation {
        token: u64,
        annotation: TokenAnnotation<'a>,
    },
    SetDeployerTradingFeeShare {
        token: u64,
        share: &'a str,
    },
    SetDeployerLabel {
        label: &'a str,
    },
    EnableFreezePrivilege {
        token: u64,
    },
    FreezeUser {
        token: u64,
        user: Address,
        freeze: bool,
    },
    RevokeFreezePrivilege {
        token: u64,
    },
    EnableQuoteToken {
        token: u64,
    },
    DisableQuoteToken {
        token: u64,
    },
}

impl<'a> SpotDeploy<'a> {
    pub(super) fn write_child(
        &self,
        w: &mut Writer,
        mode: ContainerMode,
    ) -> Result<(), LengthOverflow> {
        match self {
            Self::RegisterToken(spec) => {
                w.tagged_child("registerToken", mode, 3)?;
                spec.write_fields(w)?;
            }
            Self::RegisterToken2 {
                spec,
                max_gas,
                full_name,
            } => {
                w.tagged_child("registerToken2", mode, 2 + u8::from(full_name.is_some()))?;
                w.entry("spec", *spec)?;
                w.entry("maxGas", *max_gas)?;
                if let Some(name) = full_name {
                    w.entry("fullName", *name)?;
                }
            }
            Self::UserGenesis {
                token,
                user_and_wei,
                existing_token_and_wei,
                blacklist_users,
            } => {
                w.tagged_child("userGenesis", mode, 3 + u8::from(blacklist_users.is_some()))?;
                w.entry("token", *token)?;
                w.entry("userAndWei", user_and_wei.as_slice())?;
                w.entry("existingTokenAndWei", existing_token_and_wei.as_slice())?;
                if let Some(users) = blacklist_users {
                    w.entry("blacklistUsers", users.as_slice())?;
                }
            }
            Self::Genesis {
                token,
                max_supply,
                no_hyperliquidity,
            } => {
                w.tagged_child("genesis", mode, 2 + u8::from(*no_hyperliquidity))?;
                w.entry("token", *token)?;
                w.entry("maxSupply", *max_supply)?;
                if *no_hyperliquidity {
                    w.entry("noHyperliquidity", true)?;
                }
            }
            Self::RegisterSpot { tokens } => {
                w.tagged_child("registerSpot", mode, 1)?;
                w.entry("tokens", *tokens)?;
            }
            Self::RegisterHyperliquidity {
                spot,
                start_px,
                order_sz,
                n_orders,
                n_seeded_levels,
            } => {
                w.tagged_child(
                    "registerHyperliquidity",
                    mode,
                    4 + u8::from(n_seeded_levels.is_some()),
                )?;
                w.entry("spot", *spot)?;
                w.entry("startPx", *start_px)?;
                w.entry("orderSz", *order_sz)?;
                w.entry("nOrders", *n_orders)?;
                if let Some(count) = n_seeded_levels {
                    w.entry("nSeededLevels", *count)?;
                }
            }
            Self::RequestEvmContract {
                token,
                address,
                evm_extra_wei_decimals,
            } => {
                w.tagged_child("requestEvmContract", mode, 3)?;
                w.entry("token", *token)?;
                w.entry("address", *address)?;
                w.entry("evmExtraWeiDecimals", *evm_extra_wei_decimals)?;
            }
            Self::SetFullName { token, full_name } => {
                w.tagged_child("setFullName", mode, 2)?;
                w.entry("token", *token)?;
                w.entry("fullName", *full_name)?;
            }
            Self::SetTokenAnnotation { token, annotation } => {
                w.tagged_child("setTokenAnnotation", mode, 2)?;
                w.entry("token", *token)?;
                w.entry("annotation", annotation)?;
            }
            Self::SetDeployerTradingFeeShare { token, share } => {
                w.tagged_child("setDeployerTradingFeeShare", mode, 2)?;
                w.entry("token", *token)?;
                w.entry("share", *share)?;
            }
            Self::SetDeployerLabel { label } => {
                w.tagged_child("setDeployerLabel", mode, 1)?;
                w.entry("label", *label)?;
            }
            Self::FreezeUser {
                token,
                user,
                freeze,
            } => {
                w.tagged_child("freezeUser", mode, 3)?;
                w.entry("token", *token)?;
                w.entry("user", *user)?;
                w.entry("freeze", *freeze)?;
            }
            Self::EnableFreezePrivilege { token } => {
                w.tagged_child("enableFreezePrivilege", mode, 1)?;
                w.entry("token", *token)?;
            }
            Self::RevokeFreezePrivilege { token } => {
                w.tagged_child("revokeFreezePrivilege", mode, 1)?;
                w.entry("token", *token)?;
            }
            Self::EnableQuoteToken { token } => {
                w.tagged_child("enableQuoteToken", mode, 1)?;
                w.entry("token", *token)?;
            }
            Self::DisableQuoteToken { token } => {
                w.tagged_child("disableQuoteToken", mode, 1)?;
                w.entry("token", *token)?;
            }
        }
        Ok(())
    }

    pub(super) fn read_child(r: &mut Reader<'a>, name: &str, count: u8) -> Option<Self> {
        Some(match (name, count) {
            ("registerToken", 3) => Self::RegisterToken(TokenSpec::fields(r)?),
            ("registerToken2", 2 | 3) => Self::RegisterToken2 {
                spec: r.field("spec")?,
                max_gas: r.field("maxGas")?,
                full_name: if count == 3 {
                    Some(r.field("fullName")?)
                } else {
                    None
                },
            },
            ("userGenesis", 3 | 4) => Self::UserGenesis {
                token: r.field("token")?,
                user_and_wei: r.field("userAndWei")?,
                existing_token_and_wei: r.field("existingTokenAndWei")?,
                blacklist_users: if count == 4 {
                    Some(r.field("blacklistUsers")?)
                } else {
                    None
                },
            },
            ("genesis", 2 | 3) => Self::Genesis {
                token: r.field("token")?,
                max_supply: r.field("maxSupply")?,
                no_hyperliquidity: count == 3 && r.field("noHyperliquidity")?,
            },
            ("registerSpot", 1) => Self::RegisterSpot {
                tokens: r.field("tokens")?,
            },
            ("registerHyperliquidity", 4 | 5) => Self::RegisterHyperliquidity {
                spot: r.field("spot")?,
                start_px: r.field("startPx")?,
                order_sz: r.field("orderSz")?,
                n_orders: r.field("nOrders")?,
                n_seeded_levels: if count == 5 {
                    Some(r.field("nSeededLevels")?)
                } else {
                    None
                },
            },
            ("requestEvmContract", 3) => Self::RequestEvmContract {
                token: r.field("token")?,
                address: r.field("address")?,
                evm_extra_wei_decimals: r.field("evmExtraWeiDecimals")?,
            },
            ("setFullName", 2) => Self::SetFullName {
                token: r.field("token")?,
                full_name: r.field("fullName")?,
            },
            ("setTokenAnnotation", 2) => Self::SetTokenAnnotation {
                token: r.field("token")?,
                annotation: r.field("annotation")?,
            },
            ("setDeployerTradingFeeShare", 2) => Self::SetDeployerTradingFeeShare {
                token: r.field("token")?,
                share: r.field("share")?,
            },
            ("setDeployerLabel", 1) => Self::SetDeployerLabel {
                label: r.field("label")?,
            },
            ("enableFreezePrivilege", 1) => Self::EnableFreezePrivilege {
                token: r.field("token")?,
            },
            ("freezeUser", 3) => Self::FreezeUser {
                token: r.field("token")?,
                user: r.field("user")?,
                freeze: r.field("freeze")?,
            },
            ("revokeFreezePrivilege", 1) => Self::RevokeFreezePrivilege {
                token: r.field("token")?,
            },
            ("enableQuoteToken", 1) => Self::EnableQuoteToken {
                token: r.field("token")?,
            },
            ("disableQuoteToken", 1) => Self::DisableQuoteToken {
                token: r.field("token")?,
            },
            _ => return None,
        })
    }
}
