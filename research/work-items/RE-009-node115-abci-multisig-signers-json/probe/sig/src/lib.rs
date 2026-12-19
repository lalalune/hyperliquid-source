use serde::{Serialize, Serializer};

pub struct Row(pub [u64; 6]);
impl Serialize for Row {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0[2]) }
}
pub enum Map56 { Small(std::collections::VecDeque<(u64, Row)>), Large(std::collections::BTreeMap<u64, Row>) }
pub enum Iter<'a> { Small(std::collections::vec_deque::Iter<'a, (u64, Row)>), Large(std::collections::btree_map::Iter<'a, u64, Row>) }
impl<'a> Iterator for Iter<'a> {
    type Item = (&'a u64, &'a Row);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Iter::Small(i) => i.next().map(|(k, v)| (k, v)), Iter::Large(i) => i.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Iter::Small(i) => i.size_hint(), Iter::Large(i) => i.size_hint() }
    }
}
impl Map56 {
    pub fn iter(&self) -> Iter<'_> { match self { Map56::Small(r) => Iter::Small(r.iter()), Map56::Large(r) => Iter::Large(r.iter()) } }
}
impl Serialize for Map56 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_map(self.iter()) }
}
#[derive(Serialize)]
pub struct MultiSig { pub user_to_multi_sig_signers: Map56 }
#[derive(Serialize)]
pub struct Other { pub signers_other: Map56 }
#[derive(Serialize)]
pub struct Outer { pub a: u64, pub multi_sig: MultiSig, pub other: Other, pub b: u64, pub o0: O0, pub o1: O1, pub o2: O2, pub o3: O3, pub o4: O4, pub o5: O5 }
#[derive(Serialize)]
pub struct O0 { pub signers_o0: Map56, pub n0: u64 }
#[derive(Serialize)]
pub struct O1 { pub signers_o1: Map56, pub n1: u64 }
#[derive(Serialize)]
pub struct O2 { pub signers_o2: Map56, pub n2: u64 }
#[derive(Serialize)]
pub struct O3 { pub signers_o3: Map56, pub n3: u64 }
#[derive(Serialize)]
pub struct O4 { pub signers_o4: Map56, pub n4: u64 }
#[derive(Serialize)]
pub struct O5 { pub signers_o5: Map56, pub n5: u64 }


#[inline(never)]
pub fn write(v: &Outer) -> String {
    let mut w: Vec<u64> = std::hint::black_box(Vec::new());
    w.reserve(std::hint::black_box(7));
    std::hint::black_box(w);
    serde_json::to_string_pretty(v).unwrap()
}
