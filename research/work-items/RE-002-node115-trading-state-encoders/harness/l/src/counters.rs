//! Liquidation and abstraction counters in a module of their own (feature `counters-module`; without it they are in exch.rs).
//! In the target the MessagePack encoder of AbstractionCounters is called from another codegen unit, so it returns the
//! result pointer in rax; LLVM leaves that out for a function internal to its caller unit.
use crate::defaults::is_default;
use crate::exch::BucketCounter;
use serde::Serialize as Ser;
#[derive(Ser, Default, PartialEq)]  pub struct LiquidationCounters { #[serde(skip_serializing_if = "is_default")] pub t: u64, #[serde(skip_serializing_if = "is_default")] pub s: u64, #[serde(skip_serializing_if = "is_default")] pub c: u64, #[serde(skip_serializing_if = "is_default")] pub u: u64, #[serde(skip_serializing_if = "is_default")] pub l: u64 }
#[derive(Ser, Default, PartialEq)] pub struct AbstractionCounters {
    #[serde(skip_serializing_if = "is_default")] pub p: u64, #[serde(skip_serializing_if = "is_default")] pub m: u64, #[serde(skip_serializing_if = "is_default")] pub l: u64, #[serde(skip_serializing_if = "is_default")] pub L: u64, #[serde(skip_serializing_if = "is_default")] pub M: LiquidationCounters, #[serde(skip_serializing_if = "is_default")] pub b: LiquidationCounters, #[serde(skip_serializing_if = "is_default")] pub c: LiquidationCounters, #[serde(skip_serializing_if = "is_default")] pub s: BucketCounter, #[serde(skip_serializing_if = "is_default")] pub t: BucketCounter,
}
