//! The positions of one user, in a module of their own: the node calls this writer instead of inlining it.
use crate::defaults::is_default;
use crate::exch::{Perp, Position};
use crate::L1Map;
use serde::Serialize as Ser;
#[derive(Ser, Default, PartialEq)] pub struct PositionMap { #[serde(rename = "p", skip_serializing_if = "is_default")] pub perp_to_position: L1Map<Perp, Position>, #[serde(rename = "n", skip_serializing_if = "is_default")] pub n_open_positions: usize }
#[cfg(w_positions)] weight!(heavy);
