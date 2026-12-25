#![forbid(unsafe_code)]
//! MessagePack wire views for the named-deployer outcome book.
//! The original binary target retains its array-based codegen experiment.

use primitive_types::H160;
use serde::Serialize;

#[derive(Serialize)]
pub struct OutcomeDeployer(pub H160);

/// Borrow the existing SideMap and text without changing their serializers.
#[derive(Serialize)]
pub struct OutcomeSpec<'a, S> {
    #[serde(rename = "s")]
    pub sides: &'a S,
    #[serde(rename = "n")]
    pub name: &'a str,
    #[serde(rename = "d")]
    pub description: &'a str,
    #[serde(rename = "D")]
    pub deployer: Option<OutcomeDeployer>,
    #[serde(rename = "f")]
    pub fee: f64,
}

#[derive(Serialize)]
pub struct OutcomeEntry<'a, S> {
    #[serde(rename = "o")]
    pub spec: OutcomeSpec<'a, S>,
    #[serde(rename = "f")]
    pub fee: f64,
    #[serde(rename = "d")]
    pub description: &'a str,
}
