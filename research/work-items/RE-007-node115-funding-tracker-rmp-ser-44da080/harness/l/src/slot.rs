use crate::l1_map::L1Map;
use crate::trackers::{FundingTracker, Ntl, Perp, SeqMap};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
pub struct Slot {
    pub f: FundingTracker,
    pub a: L1Map<Perp, Vec<f64>>,
    pub b: SeqMap<Perp, Ntl>,
    pub c: f64,
    pub d: Ntl,
    pub e: BTreeSet<Perp>,
    pub g: bool,
    pub h: SeqMap<Perp, f64>,
    pub i: SeqMap<Perp, f64>,
    pub j: bool,
}

#[derive(Serialize)]
pub struct Extra1 {
    pub x1: bool,
    pub x2: bool,
    pub x3: SeqMap<Perp, f64>,
    pub x4: SeqMap<Perp, Ntl>,
    pub x5: f64,
    pub x6: Ntl,
    pub x7: BTreeSet<Perp>,
    pub x8: L1Map<Perp, Vec<f64>>,
}

pub fn run() {
    crate::emit::<Slot>();
    crate::emit::<Extra1>();
}
