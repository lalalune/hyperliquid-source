//! Clean-room Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! first-party `dex-registry` (`#3920`) `Hip3SubDeployerActionVariant` &
//! `Hip3StarSubDeployerVariant` serde codec reconstruction (Wave 3).

#![forbid(unsafe_code)]
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3StarSubDeployerVariant {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3SubDeployerActionVariant {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Hip3Star(Hip3StarSubDeployerVariant),
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InnerAction {
    One(Hip3SubDeployerActionVariant),
    Two(Hip3SubDeployerActionVariant, Hip3SubDeployerActionVariant),
    Three {
        a: Hip3SubDeployerActionVariant,
        b: Vec<Hip3SubDeployerActionVariant>,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum OuterTagged {
    PerpDeploy(InnerAction),
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TaggedDe {
    A(Hip3SubDeployerActionVariant),
}

#[inline(never)]
fn ser_a(t: &OuterTagged) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(t)
}

#[inline(never)]
fn ser_b(t: &OuterTagged) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(t)
}

#[inline(never)]
fn de_slice(b: &[u8]) -> Result<Hip3SubDeployerActionVariant, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[inline(never)]
fn de_tagged(b: &[u8]) -> Result<TaggedDe, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[inline(never)]
fn de_outer(b: &[u8]) -> Result<OuterTagged, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

fn main() {
    let t1 = black_box(OuterTagged::PerpDeploy(InnerAction::One(
        Hip3SubDeployerActionVariant::RegisterAsset,
    )));
    let t2 = black_box(OuterTagged::PerpDeploy(InnerAction::Two(
        Hip3SubDeployerActionVariant::SetOracle,
        Hip3SubDeployerActionVariant::DisableDex,
    )));
    let t3 = black_box(OuterTagged::PerpDeploy(InnerAction::Three {
        a: Hip3SubDeployerActionVariant::HaltTrading,
        b: vec![Hip3SubDeployerActionVariant::SetFundingClamps],
    }));
    let _ = black_box(ser_a(&t1));
    let _ = black_box(ser_b(&t2));
    let _ = black_box(ser_a(&t3));
    let b = black_box(&[][..]);
    let _ = black_box(de_slice(b));
    let _ = black_box(de_tagged(b));
    let _ = black_box(de_outer(b));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_packed_layout_is_one_byte() {
        assert_eq!(std::mem::size_of::<Hip3StarSubDeployerVariant>(), 1);
        assert_eq!(std::mem::size_of::<Hip3SubDeployerActionVariant>(), 1);
    }

    #[test]
    fn roundtrip_all_variants_rmp_named_and_unnamed() {
        let all = [
            Hip3SubDeployerActionVariant::RegisterAsset,
            Hip3SubDeployerActionVariant::SetOracle,
            Hip3SubDeployerActionVariant::InsertMarginTable,
            Hip3SubDeployerActionVariant::SetFeeRecipient,
            Hip3SubDeployerActionVariant::HaltTrading,
            Hip3SubDeployerActionVariant::SetMarginTableIds,
            Hip3SubDeployerActionVariant::SetOpenInterestCaps,
            Hip3SubDeployerActionVariant::SetFundingMultipliers,
            Hip3SubDeployerActionVariant::SetMarginModes,
            Hip3SubDeployerActionVariant::SetDeployerFees,
            Hip3SubDeployerActionVariant::SetFundingInterestRates,
            Hip3SubDeployerActionVariant::DisableDex,
            Hip3SubDeployerActionVariant::SetPerpAnnotation,
            Hip3SubDeployerActionVariant::MigrateDexQuoteToken,
            Hip3SubDeployerActionVariant::SetFundingClamps,
            Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::ModifyApproval),
            Hip3SubDeployerActionVariant::Hip3Star(
                Hip3StarSubDeployerVariant::ModifyBackstopLiquidatorApproval,
            ),
            Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::SetReduceOnly),
            Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::Cancel),
            Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::CancelAll),
            Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::Order),
            Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::SendAsset),
            Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::SetOracle),
        ];
        for v in all {
            let b1 = rmp_serde::to_vec(&v).unwrap();
            let b2 = rmp_serde::to_vec_named(&v).unwrap();
            assert_eq!(rmp_serde::from_slice::<Hip3SubDeployerActionVariant>(&b1).unwrap(), v);
            assert_eq!(rmp_serde::from_slice::<Hip3SubDeployerActionVariant>(&b2).unwrap(), v);
        }
    }

    #[test]
    fn tagged_outer_roundtrip_and_invalid_input_rejected() {
        let val = OuterTagged::PerpDeploy(InnerAction::Three {
            a: Hip3SubDeployerActionVariant::Hip3Star(Hip3StarSubDeployerVariant::SendAsset),
            b: vec![
                Hip3SubDeployerActionVariant::RegisterAsset,
                Hip3SubDeployerActionVariant::SetFundingClamps,
            ],
        });
        let enc = rmp_serde::to_vec_named(&val).unwrap();
        let dec: OuterTagged = rmp_serde::from_slice(&enc).unwrap();
        assert_eq!(dec, val);
        assert!(rmp_serde::from_slice::<Hip3SubDeployerActionVariant>(&[]).is_err());
    }
}
