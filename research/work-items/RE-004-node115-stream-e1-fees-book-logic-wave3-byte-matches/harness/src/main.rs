#![forbid(unsafe_code)]

use serde::{Deserialize, Deserializer};
use std::fmt;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

// =========================================================================
// 1. assets: SpotMeta::has_usdc_spot (0x3c49df0..0x3c49e6a, 122 B)
// =========================================================================
#[derive(Clone, Copy)]
pub struct Token(pub usize);

#[repr(C)]
pub struct SpotInfoUsdc {
    pub tokens: [Token; 2],
    pub pad: [u8; 0x10],
}

#[repr(C)]
pub struct TokenInfoUsdc {
    pub pad0: [u8; 0x50],
    pub spots: Vec<usize>,
    pub pad1: [u8; 0x158 - 0x68],
}

#[repr(C)]
pub struct SpotMetaUsdc {
    pub spot_infos: Vec<SpotInfoUsdc>,
    pub token_infos: Vec<TokenInfoUsdc>,
}

#[inline(never)]
pub fn e1_assets_token_usdc_spot(meta: &SpotMetaUsdc, token: usize) -> Option<usize> {
    let info = meta.token_infos.get(token).unwrap();
    for &spot in &info.spots {
        if meta.spot_infos[spot].tokens[1].0 == 0 {
            return Some(spot);
        }
    }
    None
}

// =========================================================================
// 2. assets: SpotMeta::set_quote_tokens (0x3c4a190..0x3c4a25b, 203 B)
// =========================================================================
pub struct TokenDummy(pub [u8; 0x158]);

#[repr(C)]
pub struct SpotMetaQuote {
    pub pad0: [u64; 3],
    pub token_infos: Vec<TokenDummy>,
    pub quote_tokens: Vec<usize>,
}

#[inline(never)]
pub fn e1_assets_set_quote_tokens(meta: &mut SpotMetaQuote, tokens: Vec<usize>) {
    if !meta.token_infos.is_empty() && (tokens.len() > 10 || !tokens.iter().any(|&t| t == 0)) {
        return;
    }
    for &t in &tokens {
        if t >= meta.token_infos.len() {
            return;
        }
    }
    meta.quote_tokens = tokens;
}

// =========================================================================
// 3. assets: SpotMeta::token_ledger_entry (0x3c43300..0x3c43434, 308 B)
// =========================================================================
pub struct F00(pub Vec<u8>);
impl Drop for F00 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&mut self.0);
    }
}

pub struct F30(pub [u64; 4]);
impl Drop for F30 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&mut self.0);
    }
}

#[repr(C)]
pub struct TokenInfoName {
    pub pad0: [u8; 0x30],
    pub name: String,
    pub pad1: [u8; 0x158 - 0x48],
}

#[repr(C)]
pub struct SpotMetaName {
    pub pad0: [u64; 3],
    pub token_infos: Vec<TokenInfoName>,
}

pub struct LedgerEntry {
    pub f00: F00,
    pub f30: F30,
    pub f50: u64,
    pub f58: usize,
    pub token_name: String,
}

#[inline(never)]
pub fn e1_assets_token_ledger_entry(
    f50: u64,
    token: usize,
    meta: Option<&SpotMetaName>,
    f00: F00,
    f30: F30,
) -> LedgerEntry {
    let token_name = match meta {
        Some(m) => m.token_infos.get(token).unwrap().name.clone(),
        None => "USDC".to_string(),
    };
    LedgerEntry {
        f00,
        f30,
        f50,
        f58: token,
        token_name,
    }
}

// =========================================================================
// 4. assets: 3x SpotMeta::register_evm_contract (0x2c54260, 0x55c5f40, 0x55c6080 = 3x309 B)
// =========================================================================
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EvmContract {
    pub address: [u8; 20],
    pub evm_extra_wei_decimals: i8,
}

#[repr(C)]
pub struct TokenInfoEvm {
    pub pad0: [u8; 0x12c],
    pub evm_contract: Option<EvmContract>,
    pub pad1: [u8; 0x158 - 0x12c - 22],
}

#[repr(C)]
pub struct SpotMetaEvm {
    pub pad0: [u8; 0xa8],
    pub token_infos: Vec<TokenInfoEvm>,
    pub pad1: [u8; 0x5f0 - 0xc0],
    pub map: u64,
}

#[allow(dead_code)]
pub enum UserError24 {
    Small(u8),
    E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11,
    E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23,
    E24, E25, E26, E27, E28, E29, E30, E31, E32, E33, E34, E35,
    E36, E37, E38, E39, E40, E41, E42, E43, E44, E45, E46, E47,
    E48, E49, E50, E51, E52, E53, E54, E55, E56, E57, E58, E59,
    E60, E61, E62, E63, E64, E65, E66, E67, E68, E69, E70, E71,
    E72, E73, E74, E75, E76, E77, E78, E79, E80, E81, E82, E83,
    E84, E85, E86, E87, E88, E89, E90, E91, E92, E93, E94, E95,
    E96, E97, E98, E99, E100, E101, E102, E103, E104, E105, E106, E107,
    E108, E109, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119,
    E120, E121, E122, E123, E124, E125, E126, E127, E128, E129, E130, E131,
    E132, E133, E134, E135, E136, E137, E138, E139, E140, E141, E142, E143,
    E144, E145, E146, E147, E148, E149, E150, E151, E152, E153, E154, E155,
    E156, E157, E158, E159, E160, E161, E162, E163, E164, E165, E166, E167,
    E168, E169, E170, E171, E172, E173, E174, E175, E176, E177, E178, E179,
    E180, E181, E182, E183, E184, E185, E186, E187, E188, E189, E190, E191,
    E192, E193, E194, E195, E196, E197, E198, E199, E200, E201, E202, E203,
    E204, E205, E206, E207, E208, E209, E210, E211, E212, E213, E214, E215,
    E216, E217, E218, E219, E220, E221, E222, E223, E224, E225, E226, E227,
    E228, E229, E230, E231, E232, E233, E234, E235, E236,
    InvalidInput(&'static str),
    F0, F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11,
    F12, F13, F14, F15, F16, F17, F18, F19, F20, F21, F22, F23,
    F24, F25, F26, F27, F28, F29, F30, F31, F32, F33, F34, F35,
    F36, F37, F38, F39, F40, F41, F42, F43, F44, F45, F46, F47,
    F48, F49, F50, F51, F52, F53, F54, F55, F56, F57, F58, F59,
    F60, F61, F62, F63, F64, F65, F66, F67, F68, F69, F70, F71,
    F72, F73, F74, F75, F76, F77, F78, F79, F80, F81, F82, F83,
    F84, F85, F86, F87, F88, F89, F90, F91, F92, F93, F94, F95,
    F96, F97, F98, F99, F100, F101, F102, F103, F104, F105, F106, F107,
    F108, F109, F110, F111, F112, F113, F114, F115, F116, F117, F118, F119,
    F120, F121, F122, F123, F124, F125, F126, F127, F128, F129, F130, F131,
    F132, F133, F134, F135, F136, F137, F138, F139, F140, F141, F142, F143,
    F144, F145, F146, F147, F148, F149, F150, F151, F152, F153, F154, F155,
    F156, F157, F158, F159, F160, F161, F162, F163, F164, F165, F166, F167,
    F168, F169, F170, F171, F172, F173, F174, F175, F176, F177, F178,
}

#[inline(never)]
fn ext_insert_evm(map: &mut u64, token: usize, contract: EvmContract) -> Option<EvmContract> {
    black_box((map, token, contract));
    black_box(None)
}

#[inline(never)]
pub fn e1_assets_register_evm_contract(
    meta: &mut SpotMetaEvm,
    token: usize,
    address: &[u8; 20],
    extra: i8,
) -> Result<(), UserError24> {
    let mut inner = || -> Result<(), &'static str> {
        for info in &meta.token_infos {
            if info.evm_contract.is_some_and(|c| c.address == *address) {
                return Err("Address is already used as EVM contract");
            }
        }
        if meta.token_infos.get(token).unwrap().evm_contract.is_some() {
            return Err("evm contract already set");
        }
        if extra > 18 || extra < -2 {
            return Err("EVM extra wei decimals must be between -2 and 18");
        }
        ext_insert_evm(
            &mut meta.map,
            token,
            EvmContract {
                address: *address,
                evm_extra_wei_decimals: extra,
            },
        );
        Ok(())
    };
    inner().map_err(UserError24::InvalidInput)
}

// =========================================================================
// 5. orderbook: 3x GroupingSerde::deserialize (0x241c160, 0x42211b0, 0x50d88f0 = 3x168 B)
// =========================================================================
#[allow(dead_code)]
pub enum UserErrorBlock {
    Small(u8),
    C0, C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11,
    C12, C13, C14, C15, C16, C17, C18, C19, C20, C21, C22, C23,
    C24, C25, C26, C27, C28, C29, C30, C31, C32, C33, C34, C35,
    C36, C37, C38, C39, C40, C41, C42, C43, C44, C45, C46, C47,
    C48, C49, C50, C51, C52, C53, C54, C55, C56, C57, C58, C59,
    C60, C61, C62, C63, C64, C65, C66, C67, C68, C69, C70, C71,
    C72, C73, C74, C75, C76, C77, C78, C79, C80, C81, C82, C83,
    C84, C85, C86, C87, C88, C89, C90, C91, C92, C93, C94, C95,
    C96, C97, C98, C99, C100, C101, C102, C103, C104, C105, C106, C107,
    C108, C109, C110, C111, C112, C113, C114, C115, C116, C117, C118, C119,
    C120, C121, C122, C123, C124, C125, C126, C127, C128, C129, C130, C131,
    C132, C133, C134, C135, C136, C137, C138, C139, C140, C141, C142, C143,
    C144, C145, C146, C147, C148, C149, C150, C151, C152, C153, C154, C155,
    C156, C157, C158, C159, C160, C161, C162, C163, C164, C165, C166, C167,
    C168, C169, C170, C171, C172, C173, C174, C175, C176, C177, C178, C179,
    C180,
    InvalidBlock(u32),
    D0, D1, D2, D3, D4, D5, D6, D7, D8, D9, D10, D11,
    D12, D13, D14, D15, D16, D17, D18, D19, D20, D21, D22, D23,
    D24, D25, D26, D27, D28, D29, D30, D31, D32, D33, D34, D35,
    D36, D37, D38, D39, D40, D41, D42, D43, D44, D45, D46, D47,
    D48, D49, D50, D51, D52, D53, D54, D55, D56, D57, D58, D59,
    D60, D61, D62, D63, D64, D65, D66, D67, D68, D69, D70, D71,
    D72, D73, D74, D75, D76, D77, D78, D79, D80, D81, D82, D83,
    D84, D85, D86, D87, D88, D89, D90, D91, D92, D93, D94, D95,
    D96, D97, D98, D99, D100, D101, D102, D103, D104, D105, D106, D107,
    D108, D109, D110, D111, D112, D113, D114, D115, D116, D117, D118, D119,
    D120, D121, D122, D123, D124, D125, D126, D127, D128, D129, D130, D131,
    D132, D133, D134, D135, D136, D137, D138, D139, D140, D141, D142, D143,
    D144, D145, D146, D147, D148, D149, D150, D151, D152, D153, D154, D155,
    D156, D157, D158, D159, D160, D161, D162, D163, D164, D165, D166, D167,
    D168, D169, D170, D171, D172, D173, D174, D175, D176, D177, D178, D179,
    D180, D181, D182, D183, D184, D185, D186, D187, D188, D189, D190, D191,
    D192, D193, D194, D195, D196, D197, D198, D199, D200, D201, D202, D203,
    D204, D205, D206, D207, D208, D209, D210, D211, D212, D213, D214, D215,
    D216, D217, D218, D219, D220, D221, D222, D223, D224, D225, D226, D227,
    D228, D229, D230, D231, D232, D233, D234, D235, D236, D237, D238, D239,
    D240, D241, D242, D243, D244, D245, D246, D247, D248, D249,
    Tail([u64; 13]),
}

impl fmt::Display for UserErrorBlock {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(self);
        f.write_str("e")
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
#[repr(u32)]
pub enum GroupingSerde {
    Na,
    NormalTpsl,
    PositionTpsl,
    PositionBlock(u32),
}

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "GroupingSerde")]
pub struct GroupingSerdeValidated(pub GroupingSerde);

impl TryFrom<GroupingSerde> for GroupingSerdeValidated {
    type Error = UserErrorBlock;

    #[inline(always)]
    fn try_from(g: GroupingSerde) -> Result<Self, UserErrorBlock> {
        if let GroupingSerde::PositionBlock(n) = g {
            if n <= 100_000_000 {
                Ok(Self(g))
            } else {
                Err(UserErrorBlock::InvalidBlock(3))
            }
        } else {
            Ok(Self(g))
        }
    }
}

fn force_de<'de, T: Deserialize<'de>, D: Deserializer<'de>>() {
    let f: fn(D) -> Result<T, D::Error> = T::deserialize::<D>;
    black_box(f);
}

type RmpDeSlice<'a> =
    &'a mut rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;

fn main() {
    black_box(e1_assets_token_usdc_spot as fn(&SpotMetaUsdc, usize) -> Option<usize>);
    black_box(e1_assets_set_quote_tokens as fn(&mut SpotMetaQuote, Vec<usize>));
    black_box(
        e1_assets_token_ledger_entry
            as fn(u64, usize, Option<&SpotMetaName>, F00, F30) -> LedgerEntry,
    );
    black_box(
        e1_assets_register_evm_contract
            as fn(&mut SpotMetaEvm, usize, &[u8; 20], i8) -> Result<(), UserError24>,
    );
    let mut sm = black_box(SpotMetaEvm {
        pad0: [0; 0xa8],
        token_infos: Vec::new(),
        pad1: [0; 0x5f0 - 0xc0],
        map: 0,
    });
    let _ = black_box(ext_insert_evm(
        black_box(&mut sm.map),
        black_box(1),
        black_box(EvmContract {
            address: [1; 20],
            evm_extra_wei_decimals: 2,
        }),
    ));
    force_de::<GroupingSerdeValidated, RmpDeSlice<'_>>();
}
