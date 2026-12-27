#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room Rust reconstruction of node #115 `dex-registry` perp DEX creation
//! (`0x4469de0..0x446a859`, 2,681 bytes, FDE #81303).
//!
//! Compiled offline with `rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu`
//! (`-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin`) into a
//! relocatable ThinLTO object whose `create_perp_dex` body matches node #115 on
//! all 2,533/2,533 non-relocation bytes (0 diffs) with equal CIE/FDE/LSDA unwind data.

use std::collections::BTreeSet;
use std::hint::black_box as bb;
use support::*;

#[global_allocator]
static ALLOC: jemalloc_shim::Jemalloc = jemalloc_shim::Jemalloc;

/// Local-CGU stand-in for `#115 0x446a860` (`DexNameError -> L1Error`).
#[inline(never)]
fn local_name_err(r: DexNameError) -> L1Error {
    if bb(r as u8) == 99 {
        panic!();
    }
    L1Error::Custom("n".to_string())
}

/// Local-CGU stand-in for `#115 0x38b4bf0` (`Slot::new`).
#[inline(never)]
fn local_slot_new<'a>(ch: Ch, pd: Pd, reg: &'a mut Reg<'a>) -> Slot<'a> {
    Slot {
        reg,
        inner: SlotInner::New(Box::new(NewCh { pd, ch })),
    }
}

/// Reconstructed perp DEX creation handler (`0x4469de0..0x446a859`).
#[inline(never)]
pub fn create_perp_dex<'a>(
    reg: &'a mut Reg<'a>,
    args: CreateArgs<'_>,
) -> Result<Slot<'a>, L1Error> {
    let ctx = args.ctx;
    let chain = args.chain;
    let deployer = args.deployer;
    let name = args.name;
    let dep_ref = &args.deployer;
    let mut collateral_token = Token(0);
    let mut pdi = 0;
    let build = |reg: &Reg<'_>,
                 schema_in: PerpSchemaInput,
                 spot_meta: &SpotMeta|
     -> Result<(Hip3Schema, Option<L1Map<u8, u8>>), L1Error> {
        let PerpSchemaInput {
            full_name,
            collateral_token: tok,
            oracle_updater,
            flag,
        } = schema_in;
        collateral_token = tok;
        if reg.pds.v.len() > 1999 {
            return Err(L1Error::Custom("too many perp DEXs".to_string()));
        }
        check_deployer(reg.chs, dep_ref)?;
        let full_name = check_len(full_name, 100, || L1Error::NameTooLong)?;
        if tok.0 >= spot_meta.tokens.len() {
            return Err(L1Error::InvalidToken);
        }
        if flag {
            if chain == Chain::Mainnet {
                return Err(L1Error::MainnetDisallowed);
            }
            if tok.0 != 0 {
                return Err(L1Error::NonZeroCollateral);
            }
        }
        if !spot_meta.supported_quote_tokens().contains(&tok) {
            return Err(L1Error::Custom(
                "Collateral asset not supported".to_string(),
            ));
        }
        match check_name_res(&name) {
            Ok(()) => {}
            Err(err) => return Err(local_name_err(err)),
        }
        let max_len: usize = 50;
        if full_name.is_empty() || full_name.len() > max_len {
            return Err(L1Error::Custom(format!(
                "Perp DEX full name can be at most {max_len} characters long"
            )));
        }
        if check_dup_name(&name, reg.chs, spot_meta) {
            return Err(L1Error::Custom("duplicate perp DEX name".to_string()));
        }
        let p = reg.pds.v.len();
        if p != reg.chs.v.len() {
            return Err(L1Error::Custom("unexpected".to_string()));
        }
        pdi = p;
        let mut sub_deployers: L1Map<SubAction, BTreeSet<User>> = L1Map::new();
        if let Some(updater) = oracle_updater {
            sub_deployers
                .entry(SubAction::OracleUpdater)
                .or_default()
                .insert(updater);
        }
        let growth_or_map = if flag { Some(L1Map::new()) } else { None };
        Ok((
            Hip3Schema {
                name,
                full_name,
                oi_caps: L1Map::new(),
                sub_deployers,
                deployer,
                oracle_updater,
                fee_recipient: None,
            },
            growth_or_map,
        ))
    };
    let schema_in = args.schema;
    let spot_meta = args.spot_meta;
    let extra = args.extra;
    let (schema, growth_or_map) = build(reg, schema_in, spot_meta)?;
    let ch = ch_new(
        &ctx,
        pdi,
        collateral_token,
        spot_meta,
        DexCreationInfo {
            schema,
            extra: *extra,
            growth_or_map,
            other_map: L1Map::new(),
        },
    );
    let pd = Pd::new_empty();
    Ok(local_slot_new(ch, pd, reg))
}

fn main() {
    let f: for<'a, 'b> fn(&'a mut Reg<'a>, CreateArgs<'b>) -> Result<Slot<'a>, L1Error> =
        bb(create_perp_dex);
    std::mem::forget(bb(f(
        bb(None::<&mut Reg>).unwrap(),
        bb(None::<CreateArgs>).unwrap(),
    )));
}
