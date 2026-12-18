#![allow(dead_code, unused)]
#[path = "../common.rs"]
mod common;
use common::*;

mod ballast {
    use crate::common::*;
    pub fn ring0a(d: VecDeque<(u64, [u64; 8])>) -> Vec<(u64, [u64; 8])> { d.into_iter().collect() }
    pub fn ring0b(d: VecDeque<(u64, [u64; 8])>) -> Vec<(u64, [u64; 8])> { b(1u8);d.into_iter().collect() }
    pub fn tree0a(d: BTreeMap<u64, [u64; 8]>) -> Vec<(u64, [u64; 8])> { d.into_iter().collect() }
    pub fn tree0b(d: BTreeMap<u64, [u64; 8]>) -> Vec<(u64, [u64; 8])> { b(1u8);d.into_iter().collect() }
    pub fn vtree0a(d: Vec<(u64, [u64; 8])>) -> BTreeMap<u64, [u64; 8]> { d.into_iter().collect() }
    pub fn vtree0b(d: Vec<(u64, [u64; 8])>) -> BTreeMap<u64, [u64; 8]> { b(1u8);d.into_iter().collect() }
    pub fn drows0a(d: &mut Vec<(u64, [u64; 8])>, e: Vec<(u64, [u64; 8])>) { *d = e }
    pub fn drows0b(d: &mut Vec<(u64, [u64; 8])>, e: Vec<(u64, [u64; 8])>) { b(1u8);*d = e }
    pub fn ring1a(d: VecDeque<(u64, [u64; 9])>) -> Vec<(u64, [u64; 9])> { d.into_iter().collect() }
    pub fn ring1b(d: VecDeque<(u64, [u64; 9])>) -> Vec<(u64, [u64; 9])> { b(1u8);d.into_iter().collect() }
    pub fn tree1a(d: BTreeMap<u64, [u64; 9]>) -> Vec<(u64, [u64; 9])> { d.into_iter().collect() }
    pub fn tree1b(d: BTreeMap<u64, [u64; 9]>) -> Vec<(u64, [u64; 9])> { b(1u8);d.into_iter().collect() }
    pub fn vtree1a(d: Vec<(u64, [u64; 9])>) -> BTreeMap<u64, [u64; 9]> { d.into_iter().collect() }
    pub fn vtree1b(d: Vec<(u64, [u64; 9])>) -> BTreeMap<u64, [u64; 9]> { b(1u8);d.into_iter().collect() }
    pub fn drows1a(d: &mut Vec<(u64, [u64; 9])>, e: Vec<(u64, [u64; 9])>) { *d = e }
    pub fn drows1b(d: &mut Vec<(u64, [u64; 9])>, e: Vec<(u64, [u64; 9])>) { b(1u8);*d = e }
    pub fn ring2a(d: VecDeque<(u64, [u64; 10])>) -> Vec<(u64, [u64; 10])> { d.into_iter().collect() }
    pub fn ring2b(d: VecDeque<(u64, [u64; 10])>) -> Vec<(u64, [u64; 10])> { b(1u8);d.into_iter().collect() }
    pub fn tree2a(d: BTreeMap<u64, [u64; 10]>) -> Vec<(u64, [u64; 10])> { d.into_iter().collect() }
    pub fn tree2b(d: BTreeMap<u64, [u64; 10]>) -> Vec<(u64, [u64; 10])> { b(1u8);d.into_iter().collect() }
    pub fn vtree2a(d: Vec<(u64, [u64; 10])>) -> BTreeMap<u64, [u64; 10]> { d.into_iter().collect() }
    pub fn vtree2b(d: Vec<(u64, [u64; 10])>) -> BTreeMap<u64, [u64; 10]> { b(1u8);d.into_iter().collect() }
    pub fn drows2a(d: &mut Vec<(u64, [u64; 10])>, e: Vec<(u64, [u64; 10])>) { *d = e }
    pub fn drows2b(d: &mut Vec<(u64, [u64; 10])>, e: Vec<(u64, [u64; 10])>) { b(1u8);*d = e }
    pub fn ring3a(d: VecDeque<(u64, [u64; 11])>) -> Vec<(u64, [u64; 11])> { d.into_iter().collect() }
    pub fn ring3b(d: VecDeque<(u64, [u64; 11])>) -> Vec<(u64, [u64; 11])> { b(1u8);d.into_iter().collect() }
    pub fn tree3a(d: BTreeMap<u64, [u64; 11]>) -> Vec<(u64, [u64; 11])> { d.into_iter().collect() }
    pub fn tree3b(d: BTreeMap<u64, [u64; 11]>) -> Vec<(u64, [u64; 11])> { b(1u8);d.into_iter().collect() }
    pub fn vtree3a(d: Vec<(u64, [u64; 11])>) -> BTreeMap<u64, [u64; 11]> { d.into_iter().collect() }
    pub fn vtree3b(d: Vec<(u64, [u64; 11])>) -> BTreeMap<u64, [u64; 11]> { b(1u8);d.into_iter().collect() }
    pub fn drows3a(d: &mut Vec<(u64, [u64; 11])>, e: Vec<(u64, [u64; 11])>) { *d = e }
    pub fn drows3b(d: &mut Vec<(u64, [u64; 11])>, e: Vec<(u64, [u64; 11])>) { b(1u8);*d = e }
    pub fn ring4a(d: VecDeque<(u64, [u64; 12])>) -> Vec<(u64, [u64; 12])> { d.into_iter().collect() }
    pub fn ring4b(d: VecDeque<(u64, [u64; 12])>) -> Vec<(u64, [u64; 12])> { b(1u8);d.into_iter().collect() }
    pub fn tree4a(d: BTreeMap<u64, [u64; 12]>) -> Vec<(u64, [u64; 12])> { d.into_iter().collect() }
    pub fn tree4b(d: BTreeMap<u64, [u64; 12]>) -> Vec<(u64, [u64; 12])> { b(1u8);d.into_iter().collect() }
    pub fn vtree4a(d: Vec<(u64, [u64; 12])>) -> BTreeMap<u64, [u64; 12]> { d.into_iter().collect() }
    pub fn vtree4b(d: Vec<(u64, [u64; 12])>) -> BTreeMap<u64, [u64; 12]> { b(1u8);d.into_iter().collect() }
    pub fn drows4a(d: &mut Vec<(u64, [u64; 12])>, e: Vec<(u64, [u64; 12])>) { *d = e }
    pub fn drows4b(d: &mut Vec<(u64, [u64; 12])>, e: Vec<(u64, [u64; 12])>) { b(1u8);*d = e }
    pub fn ring5a(d: VecDeque<(u64, [u64; 13])>) -> Vec<(u64, [u64; 13])> { d.into_iter().collect() }
    pub fn ring5b(d: VecDeque<(u64, [u64; 13])>) -> Vec<(u64, [u64; 13])> { b(1u8);d.into_iter().collect() }
    pub fn tree5a(d: BTreeMap<u64, [u64; 13]>) -> Vec<(u64, [u64; 13])> { d.into_iter().collect() }
    pub fn tree5b(d: BTreeMap<u64, [u64; 13]>) -> Vec<(u64, [u64; 13])> { b(1u8);d.into_iter().collect() }
    pub fn vtree5a(d: Vec<(u64, [u64; 13])>) -> BTreeMap<u64, [u64; 13]> { d.into_iter().collect() }
    pub fn vtree5b(d: Vec<(u64, [u64; 13])>) -> BTreeMap<u64, [u64; 13]> { b(1u8);d.into_iter().collect() }
    pub fn drows5a(d: &mut Vec<(u64, [u64; 13])>, e: Vec<(u64, [u64; 13])>) { *d = e }
    pub fn drows5b(d: &mut Vec<(u64, [u64; 13])>, e: Vec<(u64, [u64; 13])>) { b(1u8);*d = e }
    pub fn ring6a(d: VecDeque<(u64, [u64; 14])>) -> Vec<(u64, [u64; 14])> { d.into_iter().collect() }
    pub fn ring6b(d: VecDeque<(u64, [u64; 14])>) -> Vec<(u64, [u64; 14])> { b(1u8);d.into_iter().collect() }
    pub fn tree6a(d: BTreeMap<u64, [u64; 14]>) -> Vec<(u64, [u64; 14])> { d.into_iter().collect() }
    pub fn tree6b(d: BTreeMap<u64, [u64; 14]>) -> Vec<(u64, [u64; 14])> { b(1u8);d.into_iter().collect() }
    pub fn vtree6a(d: Vec<(u64, [u64; 14])>) -> BTreeMap<u64, [u64; 14]> { d.into_iter().collect() }
    pub fn vtree6b(d: Vec<(u64, [u64; 14])>) -> BTreeMap<u64, [u64; 14]> { b(1u8);d.into_iter().collect() }
    pub fn drows6a(d: &mut Vec<(u64, [u64; 14])>, e: Vec<(u64, [u64; 14])>) { *d = e }
    pub fn drows6b(d: &mut Vec<(u64, [u64; 14])>, e: Vec<(u64, [u64; 14])>) { b(1u8);*d = e }
    pub fn ring7a(d: VecDeque<(u64, [u64; 15])>) -> Vec<(u64, [u64; 15])> { d.into_iter().collect() }
    pub fn ring7b(d: VecDeque<(u64, [u64; 15])>) -> Vec<(u64, [u64; 15])> { b(1u8);d.into_iter().collect() }
    pub fn tree7a(d: BTreeMap<u64, [u64; 15]>) -> Vec<(u64, [u64; 15])> { d.into_iter().collect() }
    pub fn tree7b(d: BTreeMap<u64, [u64; 15]>) -> Vec<(u64, [u64; 15])> { b(1u8);d.into_iter().collect() }
    pub fn vtree7a(d: Vec<(u64, [u64; 15])>) -> BTreeMap<u64, [u64; 15]> { d.into_iter().collect() }
    pub fn vtree7b(d: Vec<(u64, [u64; 15])>) -> BTreeMap<u64, [u64; 15]> { b(1u8);d.into_iter().collect() }
    pub fn drows7a(d: &mut Vec<(u64, [u64; 15])>, e: Vec<(u64, [u64; 15])>) { *d = e }
    pub fn drows7b(d: &mut Vec<(u64, [u64; 15])>, e: Vec<(u64, [u64; 15])>) { b(1u8);*d = e }
    pub fn ring8a(d: VecDeque<(u64, [u64; 16])>) -> Vec<(u64, [u64; 16])> { d.into_iter().collect() }
    pub fn ring8b(d: VecDeque<(u64, [u64; 16])>) -> Vec<(u64, [u64; 16])> { b(1u8);d.into_iter().collect() }
    pub fn tree8a(d: BTreeMap<u64, [u64; 16]>) -> Vec<(u64, [u64; 16])> { d.into_iter().collect() }
    pub fn tree8b(d: BTreeMap<u64, [u64; 16]>) -> Vec<(u64, [u64; 16])> { b(1u8);d.into_iter().collect() }
    pub fn vtree8a(d: Vec<(u64, [u64; 16])>) -> BTreeMap<u64, [u64; 16]> { d.into_iter().collect() }
    pub fn vtree8b(d: Vec<(u64, [u64; 16])>) -> BTreeMap<u64, [u64; 16]> { b(1u8);d.into_iter().collect() }
    pub fn drows8a(d: &mut Vec<(u64, [u64; 16])>, e: Vec<(u64, [u64; 16])>) { *d = e }
    pub fn drows8b(d: &mut Vec<(u64, [u64; 16])>, e: Vec<(u64, [u64; 16])>) { b(1u8);*d = e }
    pub fn ring9a(d: VecDeque<(u64, [u64; 17])>) -> Vec<(u64, [u64; 17])> { d.into_iter().collect() }
    pub fn ring9b(d: VecDeque<(u64, [u64; 17])>) -> Vec<(u64, [u64; 17])> { b(1u8);d.into_iter().collect() }
    pub fn tree9a(d: BTreeMap<u64, [u64; 17]>) -> Vec<(u64, [u64; 17])> { d.into_iter().collect() }
    pub fn tree9b(d: BTreeMap<u64, [u64; 17]>) -> Vec<(u64, [u64; 17])> { b(1u8);d.into_iter().collect() }
    pub fn vtree9a(d: Vec<(u64, [u64; 17])>) -> BTreeMap<u64, [u64; 17]> { d.into_iter().collect() }
    pub fn vtree9b(d: Vec<(u64, [u64; 17])>) -> BTreeMap<u64, [u64; 17]> { b(1u8);d.into_iter().collect() }
    pub fn drows9a(d: &mut Vec<(u64, [u64; 17])>, e: Vec<(u64, [u64; 17])>) { *d = e }
    pub fn drows9b(d: &mut Vec<(u64, [u64; 17])>, e: Vec<(u64, [u64; 17])>) { b(1u8);*d = e }
    pub fn ring10a(d: VecDeque<(u64, [u64; 18])>) -> Vec<(u64, [u64; 18])> { d.into_iter().collect() }
    pub fn ring10b(d: VecDeque<(u64, [u64; 18])>) -> Vec<(u64, [u64; 18])> { b(1u8);d.into_iter().collect() }
    pub fn tree10a(d: BTreeMap<u64, [u64; 18]>) -> Vec<(u64, [u64; 18])> { d.into_iter().collect() }
    pub fn tree10b(d: BTreeMap<u64, [u64; 18]>) -> Vec<(u64, [u64; 18])> { b(1u8);d.into_iter().collect() }
    pub fn vtree10a(d: Vec<(u64, [u64; 18])>) -> BTreeMap<u64, [u64; 18]> { d.into_iter().collect() }
    pub fn vtree10b(d: Vec<(u64, [u64; 18])>) -> BTreeMap<u64, [u64; 18]> { b(1u8);d.into_iter().collect() }
    pub fn drows10a(d: &mut Vec<(u64, [u64; 18])>, e: Vec<(u64, [u64; 18])>) { *d = e }
    pub fn drows10b(d: &mut Vec<(u64, [u64; 18])>, e: Vec<(u64, [u64; 18])>) { b(1u8);*d = e }
    pub fn ring11a(d: VecDeque<(u64, [u64; 19])>) -> Vec<(u64, [u64; 19])> { d.into_iter().collect() }
    pub fn ring11b(d: VecDeque<(u64, [u64; 19])>) -> Vec<(u64, [u64; 19])> { b(1u8);d.into_iter().collect() }
    pub fn tree11a(d: BTreeMap<u64, [u64; 19]>) -> Vec<(u64, [u64; 19])> { d.into_iter().collect() }
    pub fn tree11b(d: BTreeMap<u64, [u64; 19]>) -> Vec<(u64, [u64; 19])> { b(1u8);d.into_iter().collect() }
    pub fn vtree11a(d: Vec<(u64, [u64; 19])>) -> BTreeMap<u64, [u64; 19]> { d.into_iter().collect() }
    pub fn vtree11b(d: Vec<(u64, [u64; 19])>) -> BTreeMap<u64, [u64; 19]> { b(1u8);d.into_iter().collect() }
    pub fn drows11a(d: &mut Vec<(u64, [u64; 19])>, e: Vec<(u64, [u64; 19])>) { *d = e }
    pub fn drows11b(d: &mut Vec<(u64, [u64; 19])>, e: Vec<(u64, [u64; 19])>) { b(1u8);*d = e }
    pub fn ring12a(d: VecDeque<(u64, [u64; 20])>) -> Vec<(u64, [u64; 20])> { d.into_iter().collect() }
    pub fn ring12b(d: VecDeque<(u64, [u64; 20])>) -> Vec<(u64, [u64; 20])> { b(1u8);d.into_iter().collect() }
    pub fn tree12a(d: BTreeMap<u64, [u64; 20]>) -> Vec<(u64, [u64; 20])> { d.into_iter().collect() }
    pub fn tree12b(d: BTreeMap<u64, [u64; 20]>) -> Vec<(u64, [u64; 20])> { b(1u8);d.into_iter().collect() }
    pub fn vtree12a(d: Vec<(u64, [u64; 20])>) -> BTreeMap<u64, [u64; 20]> { d.into_iter().collect() }
    pub fn vtree12b(d: Vec<(u64, [u64; 20])>) -> BTreeMap<u64, [u64; 20]> { b(1u8);d.into_iter().collect() }
    pub fn drows12a(d: &mut Vec<(u64, [u64; 20])>, e: Vec<(u64, [u64; 20])>) { *d = e }
    pub fn drows12b(d: &mut Vec<(u64, [u64; 20])>, e: Vec<(u64, [u64; 20])>) { b(1u8);*d = e }
    pub fn ring13a(d: VecDeque<(u64, [u64; 21])>) -> Vec<(u64, [u64; 21])> { d.into_iter().collect() }
    pub fn ring13b(d: VecDeque<(u64, [u64; 21])>) -> Vec<(u64, [u64; 21])> { b(1u8);d.into_iter().collect() }
    pub fn tree13a(d: BTreeMap<u64, [u64; 21]>) -> Vec<(u64, [u64; 21])> { d.into_iter().collect() }
    pub fn tree13b(d: BTreeMap<u64, [u64; 21]>) -> Vec<(u64, [u64; 21])> { b(1u8);d.into_iter().collect() }
    pub fn vtree13a(d: Vec<(u64, [u64; 21])>) -> BTreeMap<u64, [u64; 21]> { d.into_iter().collect() }
    pub fn vtree13b(d: Vec<(u64, [u64; 21])>) -> BTreeMap<u64, [u64; 21]> { b(1u8);d.into_iter().collect() }
    pub fn drows13a(d: &mut Vec<(u64, [u64; 21])>, e: Vec<(u64, [u64; 21])>) { *d = e }
    pub fn drows13b(d: &mut Vec<(u64, [u64; 21])>, e: Vec<(u64, [u64; 21])>) { b(1u8);*d = e }
    pub fn ring14a(d: VecDeque<(u64, [u64; 22])>) -> Vec<(u64, [u64; 22])> { d.into_iter().collect() }
    pub fn ring14b(d: VecDeque<(u64, [u64; 22])>) -> Vec<(u64, [u64; 22])> { b(1u8);d.into_iter().collect() }
    pub fn tree14a(d: BTreeMap<u64, [u64; 22]>) -> Vec<(u64, [u64; 22])> { d.into_iter().collect() }
    pub fn tree14b(d: BTreeMap<u64, [u64; 22]>) -> Vec<(u64, [u64; 22])> { b(1u8);d.into_iter().collect() }
    pub fn vtree14a(d: Vec<(u64, [u64; 22])>) -> BTreeMap<u64, [u64; 22]> { d.into_iter().collect() }
    pub fn vtree14b(d: Vec<(u64, [u64; 22])>) -> BTreeMap<u64, [u64; 22]> { b(1u8);d.into_iter().collect() }
    pub fn drows14a(d: &mut Vec<(u64, [u64; 22])>, e: Vec<(u64, [u64; 22])>) { *d = e }
    pub fn drows14b(d: &mut Vec<(u64, [u64; 22])>, e: Vec<(u64, [u64; 22])>) { b(1u8);*d = e }
    pub fn ring15a(d: VecDeque<(u64, [u64; 23])>) -> Vec<(u64, [u64; 23])> { d.into_iter().collect() }
    pub fn ring15b(d: VecDeque<(u64, [u64; 23])>) -> Vec<(u64, [u64; 23])> { b(1u8);d.into_iter().collect() }
    pub fn tree15a(d: BTreeMap<u64, [u64; 23]>) -> Vec<(u64, [u64; 23])> { d.into_iter().collect() }
    pub fn tree15b(d: BTreeMap<u64, [u64; 23]>) -> Vec<(u64, [u64; 23])> { b(1u8);d.into_iter().collect() }
    pub fn vtree15a(d: Vec<(u64, [u64; 23])>) -> BTreeMap<u64, [u64; 23]> { d.into_iter().collect() }
    pub fn vtree15b(d: Vec<(u64, [u64; 23])>) -> BTreeMap<u64, [u64; 23]> { b(1u8);d.into_iter().collect() }
    pub fn drows15a(d: &mut Vec<(u64, [u64; 23])>, e: Vec<(u64, [u64; 23])>) { *d = e }
    pub fn drows15b(d: &mut Vec<(u64, [u64; 23])>, e: Vec<(u64, [u64; 23])>) { b(1u8);*d = e }
    crate::common::weight! { w0 1; w1 2; w2 3; w3 4; w4 5; w5 6; w6 7; w7 8; w8 9; w9 10; w10 11; w11 12; w12 13; w13 14; w14 15; w15 16; w16 17; w17 18; w18 19; w19 20; w20 21; w21 22; w22 23; w23 24; w24 25; w25 26; w26 27; w27 28; w28 29; w29 30; w30 31; w31 32; w32 33; w33 34; w34 35; w35 36; w36 37; w37 38; w38 39; w39 40; w40 41; w41 42; w42 43; w43 44; w44 45; w45 46; w46 47; w47 48; }
}

fn main() {
    b(ballast::ring0a as *const ());
    b(ballast::ring0b as *const ());
    b(ballast::tree0a as *const ());
    b(ballast::tree0b as *const ());
    b(ballast::vtree0a as *const ());
    b(ballast::vtree0b as *const ());
    b(ballast::drows0a as *const ());
    b(ballast::drows0b as *const ());
    b(ballast::ring1a as *const ());
    b(ballast::ring1b as *const ());
    b(ballast::tree1a as *const ());
    b(ballast::tree1b as *const ());
    b(ballast::vtree1a as *const ());
    b(ballast::vtree1b as *const ());
    b(ballast::drows1a as *const ());
    b(ballast::drows1b as *const ());
    b(ballast::ring2a as *const ());
    b(ballast::ring2b as *const ());
    b(ballast::tree2a as *const ());
    b(ballast::tree2b as *const ());
    b(ballast::vtree2a as *const ());
    b(ballast::vtree2b as *const ());
    b(ballast::drows2a as *const ());
    b(ballast::drows2b as *const ());
    b(ballast::ring3a as *const ());
    b(ballast::ring3b as *const ());
    b(ballast::tree3a as *const ());
    b(ballast::tree3b as *const ());
    b(ballast::vtree3a as *const ());
    b(ballast::vtree3b as *const ());
    b(ballast::drows3a as *const ());
    b(ballast::drows3b as *const ());
    b(ballast::ring4a as *const ());
    b(ballast::ring4b as *const ());
    b(ballast::tree4a as *const ());
    b(ballast::tree4b as *const ());
    b(ballast::vtree4a as *const ());
    b(ballast::vtree4b as *const ());
    b(ballast::drows4a as *const ());
    b(ballast::drows4b as *const ());
    b(ballast::ring5a as *const ());
    b(ballast::ring5b as *const ());
    b(ballast::tree5a as *const ());
    b(ballast::tree5b as *const ());
    b(ballast::vtree5a as *const ());
    b(ballast::vtree5b as *const ());
    b(ballast::drows5a as *const ());
    b(ballast::drows5b as *const ());
    b(ballast::ring6a as *const ());
    b(ballast::ring6b as *const ());
    b(ballast::tree6a as *const ());
    b(ballast::tree6b as *const ());
    b(ballast::vtree6a as *const ());
    b(ballast::vtree6b as *const ());
    b(ballast::drows6a as *const ());
    b(ballast::drows6b as *const ());
    b(ballast::ring7a as *const ());
    b(ballast::ring7b as *const ());
    b(ballast::tree7a as *const ());
    b(ballast::tree7b as *const ());
    b(ballast::vtree7a as *const ());
    b(ballast::vtree7b as *const ());
    b(ballast::drows7a as *const ());
    b(ballast::drows7b as *const ());
    b(ballast::ring8a as *const ());
    b(ballast::ring8b as *const ());
    b(ballast::tree8a as *const ());
    b(ballast::tree8b as *const ());
    b(ballast::vtree8a as *const ());
    b(ballast::vtree8b as *const ());
    b(ballast::drows8a as *const ());
    b(ballast::drows8b as *const ());
    b(ballast::ring9a as *const ());
    b(ballast::ring9b as *const ());
    b(ballast::tree9a as *const ());
    b(ballast::tree9b as *const ());
    b(ballast::vtree9a as *const ());
    b(ballast::vtree9b as *const ());
    b(ballast::drows9a as *const ());
    b(ballast::drows9b as *const ());
    b(ballast::ring10a as *const ());
    b(ballast::ring10b as *const ());
    b(ballast::tree10a as *const ());
    b(ballast::tree10b as *const ());
    b(ballast::vtree10a as *const ());
    b(ballast::vtree10b as *const ());
    b(ballast::drows10a as *const ());
    b(ballast::drows10b as *const ());
    b(ballast::ring11a as *const ());
    b(ballast::ring11b as *const ());
    b(ballast::tree11a as *const ());
    b(ballast::tree11b as *const ());
    b(ballast::vtree11a as *const ());
    b(ballast::vtree11b as *const ());
    b(ballast::drows11a as *const ());
    b(ballast::drows11b as *const ());
    b(ballast::ring12a as *const ());
    b(ballast::ring12b as *const ());
    b(ballast::tree12a as *const ());
    b(ballast::tree12b as *const ());
    b(ballast::vtree12a as *const ());
    b(ballast::vtree12b as *const ());
    b(ballast::drows12a as *const ());
    b(ballast::drows12b as *const ());
    b(ballast::ring13a as *const ());
    b(ballast::ring13b as *const ());
    b(ballast::tree13a as *const ());
    b(ballast::tree13b as *const ());
    b(ballast::vtree13a as *const ());
    b(ballast::vtree13b as *const ());
    b(ballast::drows13a as *const ());
    b(ballast::drows13b as *const ());
    b(ballast::ring14a as *const ());
    b(ballast::ring14b as *const ());
    b(ballast::tree14a as *const ());
    b(ballast::tree14b as *const ());
    b(ballast::vtree14a as *const ());
    b(ballast::vtree14b as *const ());
    b(ballast::drows14a as *const ());
    b(ballast::drows14b as *const ());
    b(ballast::ring15a as *const ());
    b(ballast::ring15b as *const ());
    b(ballast::tree15a as *const ());
    b(ballast::tree15b as *const ());
    b(ballast::vtree15a as *const ());
    b(ballast::vtree15b as *const ());
    b(ballast::drows15a as *const ());
    b(ballast::drows15b as *const ());
    b(ballast::w0 as fn(u64, u64) -> u64);
    b(ballast::w1 as fn(u64, u64) -> u64);
    b(ballast::w2 as fn(u64, u64) -> u64);
    b(ballast::w3 as fn(u64, u64) -> u64);
    b(ballast::w4 as fn(u64, u64) -> u64);
    b(ballast::w5 as fn(u64, u64) -> u64);
    b(ballast::w6 as fn(u64, u64) -> u64);
    b(ballast::w7 as fn(u64, u64) -> u64);
    b(ballast::w8 as fn(u64, u64) -> u64);
    b(ballast::w9 as fn(u64, u64) -> u64);
    b(ballast::w10 as fn(u64, u64) -> u64);
    b(ballast::w11 as fn(u64, u64) -> u64);
    b(ballast::w12 as fn(u64, u64) -> u64);
    b(ballast::w13 as fn(u64, u64) -> u64);
    b(ballast::w14 as fn(u64, u64) -> u64);
    b(ballast::w15 as fn(u64, u64) -> u64);
    b(ballast::w16 as fn(u64, u64) -> u64);
    b(ballast::w17 as fn(u64, u64) -> u64);
    b(ballast::w18 as fn(u64, u64) -> u64);
    b(ballast::w19 as fn(u64, u64) -> u64);
    b(ballast::w20 as fn(u64, u64) -> u64);
    b(ballast::w21 as fn(u64, u64) -> u64);
    b(ballast::w22 as fn(u64, u64) -> u64);
    b(ballast::w23 as fn(u64, u64) -> u64);
    b(ballast::w24 as fn(u64, u64) -> u64);
    b(ballast::w25 as fn(u64, u64) -> u64);
    b(ballast::w26 as fn(u64, u64) -> u64);
    b(ballast::w27 as fn(u64, u64) -> u64);
    b(ballast::w28 as fn(u64, u64) -> u64);
    b(ballast::w29 as fn(u64, u64) -> u64);
    b(ballast::w30 as fn(u64, u64) -> u64);
    b(ballast::w31 as fn(u64, u64) -> u64);
    b(ballast::w32 as fn(u64, u64) -> u64);
    b(ballast::w33 as fn(u64, u64) -> u64);
    b(ballast::w34 as fn(u64, u64) -> u64);
    b(ballast::w35 as fn(u64, u64) -> u64);
    b(ballast::w36 as fn(u64, u64) -> u64);
    b(ballast::w37 as fn(u64, u64) -> u64);
    b(ballast::w38 as fn(u64, u64) -> u64);
    b(ballast::w39 as fn(u64, u64) -> u64);
    b(ballast::w40 as fn(u64, u64) -> u64);
    b(ballast::w41 as fn(u64, u64) -> u64);
    b(ballast::w42 as fn(u64, u64) -> u64);
    b(ballast::w43 as fn(u64, u64) -> u64);
    b(ballast::w44 as fn(u64, u64) -> u64);
    b(ballast::w45 as fn(u64, u64) -> u64);
    b(ballast::w46 as fn(u64, u64) -> u64);
    b(ballast::w47 as fn(u64, u64) -> u64);
    b(other_tree as fn(_) -> _);
    b(other_words as fn(_) -> _);
}
