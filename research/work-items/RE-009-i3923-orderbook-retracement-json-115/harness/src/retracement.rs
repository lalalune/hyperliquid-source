//! Trailing-stop retracement of an untriggered order: a percentage in decibps or
//! an absolute price for market M. Variant and type names follow the Debug
//! output decoded in RE-001-node115-trailing-retracement-debug.
//!
//! The payload words are interior-mutable stand-ins. With plain `u64` and
//! `NonZeroU64` payloads rustc passes the payload by value to the outlined
//! `serialize_newtype_variant`; node 115 passes its address and loads it after
//! the key is written, which this build reproduces only when the payload is not
//! `Freeze` (see offline.log). The real payload types are not established.
use serde::{Serialize, Serializer};
use std::marker::PhantomData;
use std::sync::atomic::AtomicU64;

#[derive(Serialize)]
#[serde(bound = "")]
pub enum Retracement<M> {
    Pct(Decibps),
    Px(Px<M>),
}

#[derive(Serialize)]
pub struct Decibps(pub AtomicU64);

pub struct Spot;
pub struct Perp;

pub struct Px<M>(pub AtomicU64, pub PhantomData<M>);

impl<M> Serialize for Px<M> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
