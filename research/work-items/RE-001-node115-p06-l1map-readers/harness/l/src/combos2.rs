// Same candidate list idea as combos.rs, with values that are never dropped outside their row (M = 1).
use std::collections::*;
#[inline(never)] fn x0(s: &str) {
    all3::<u64, R<(L1Map<u64,L1Map<u64,u64>>,[u64;12]),1>, 1>(s);
    all3::<User, R<(u64,Date),1>, 1>(s);
    all3::<H160, R<Choice,1>, 1>(s);
    all3::<User, R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
    all3::<Address, R<(String,String,[u64;5]),1>, 1>(s);
    all3::<Hash32, R<[u64;5],1>, 1>(s);
    all3::<u8, R<([u64;2],[u64;2],Option<String>,[u64;1]),1>, 1>(s);
    all3::<String, R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
    all3::<String, R<C<Option<u64>,Option<String>,u64>,1>, 1>(s);
    all3::<u64, R<[u64;3],1>, 1>(s);
    all3::<H160, R<Vec<D<44>>,1>, 1>(s);
    all3::<u64, R<[u64;6],1>, 1>(s);
    all3::<H160, R<[u64;9],1>, 1>(s);
    all3::<(u64,H160), R<[u64;1],1>, 1>(s);
    all3::<H160, R<Vec<u64>,1>, 1>(s);
    all3::<(u64,Address), R<Date,1>, 1>(s);
    all3::<Address, R<[u64;2],1>, 1>(s);
    all3::<(u64,Address), R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<User, R<Date,1>, 1>(s);
    all3::<Hash32, R<C<String,String,L1Map<u16,[u64;4]>,[u64;6]>,1>, 1>(s);
}
#[inline(never)] fn x1(s: &str) {
    all3::<H160, R<(String,L1Map<u64,u64>,[u64;3]),1>, 1>(s);
    all3::<User, R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<Address, R<Choice,1>, 1>(s);
    all3::<Hash32, R<String,1>, 1>(s);
    all3::<H128, R<u64,1>, 1>(s);
    all3::<String, R<(u64,Date),1>, 1>(s);
    all3::<String, R<C<String,Vec<String>,Option<String>,[u64;3]>,1>, 1>(s);
    all3::<String, R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
    all3::<H160, R<C<Vec<u64>,u64,L1Map<u64,R<With<C<Option<u64>,[u64;4],Vec<u64>,[u64;2],Option<Vec<[u64;4]>>,[u64;12]>>>>,BTreeMap<u64,()>>,1>, 1>(s);
    all3::<u64, R<[u64;5],1>, 1>(s);
    all3::<H160, R<[u64;4],1>, 1>(s);
    all3::<(u64,H160), R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<H160, R<[u64;12],1>, 1>(s);
    all3::<(u64,Address), R<[u64;9],1>, 1>(s);
    all3::<Address, R<[u64;1],1>, 1>(s);
    all3::<(u64,Address), R<Vec<u64>,1>, 1>(s);
    all3::<User, R<[u64;9],1>, 1>(s);
    all3::<H160, R<(String,String,[u64;5]),1>, 1>(s);
    all3::<User, R<Vec<u64>,1>, 1>(s);
    all3::<H160, R<C<String,L1Map<u16,[u64;3]>,[u64;3]>,1>, 1>(s);
}
#[inline(never)] fn x2(s: &str) {
    all3::<Address, R<(L1Map<u64,u64>,L1Map<u64,u64>,L1Map<u64,u64>,L1Map<u64,u64>),1>, 1>(s);
    all3::<Hash32, R<[u64;2],1>, 1>(s);
    all3::<H128, R<f64,1>, 1>(s);
    all3::<String, R<Date,1>, 1>(s);
    all3::<Hash32, R<C<String,String,L1Map<u64,[u64;4]>,[u64;6]>,1>, 1>(s);
    all3::<String, R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<String, R<C<L1Map<u64,String>,[u64;6]>,1>, 1>(s);
    all3::<u64, R<String,1>, 1>(s);
    all3::<H160, R<[u64;3],1>, 1>(s);
    all3::<(u64,H160), R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
    all3::<H160, R<[u64;6],1>, 1>(s);
    all3::<(u64,Address), R<[u64;4],1>, 1>(s);
    all3::<Address, R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<(u64,Address), R<[u64;12],1>, 1>(s);
    all3::<User, R<[u64;4],1>, 1>(s);
    all3::<H160, R<(L1Map<u64,L1Map<u64,u64>>,[u64;1]),1>, 1>(s);
    all3::<User, R<[u64;12],1>, 1>(s);
    all3::<H160, R<(u64,bool,bool),1>, 1>(s);
    all3::<Hash32, R<[u64;1],1>, 1>(s);
}
#[inline(never)] fn x3(s: &str) {
    all3::<(u64,H160), R<(BTreeMap<u64,u64>,[u64;5]),1>, 1>(s);
    all3::<String, R<[u64;9],1>, 1>(s);
    all3::<u64, R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
    all3::<String, R<Vec<u64>,1>, 1>(s);
    all3::<(u64,u64), R<C<L1Map<u64,[u64;5]>,[u64;3]>,1>, 1>(s);
    all3::<u64, R<[u64;2],1>, 1>(s);
    all3::<H160, R<C<L1Map<u64,[u64;2]>,u64>,1>, 1>(s);
    all3::<(u64,H160), R<(u64,Date),1>, 1>(s);
    all3::<H160, R<[u64;5],1>, 1>(s);
    all3::<(u64,Address), R<[u64;3],1>, 1>(s);
    all3::<Address, R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
    all3::<(u64,Address), R<[u64;6],1>, 1>(s);
    all3::<User, R<[u64;3],1>, 1>(s);
    all3::<H160, R<(BTreeMap<H160,u64>,[u64;1]),1>, 1>(s);
    all3::<User, R<[u64;6],1>, 1>(s);
    all3::<H160, R<(u32,bool),1>, 1>(s);
    all3::<Hash32, R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<u32, R<(String,L1Map<u64,u64>,[u64;1]),1>, 1>(s);
    all3::<String, R<[u64;4],1>, 1>(s);
}
#[inline(never)] fn x4(s: &str) {
    all3::<(u64,H160), R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<String, R<[u64;12],1>, 1>(s);
    all3::<(u64,u64), R<Vec<D<41>>,1>, 1>(s);
    all3::<u64, R<[u64;1],1>, 1>(s);
    all3::<H160, R<C<String,L1Map<u64,[u64;3]>,[u64;3]>,1>, 1>(s);
    all3::<(u64,H160), R<Date,1>, 1>(s);
    all3::<H160, R<String,1>, 1>(s);
    all3::<(u64,H160), R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
    all3::<Address, R<(u64,Date),1>, 1>(s);
    all3::<(u64,Address), R<[u64;5],1>, 1>(s);
    all3::<Address, R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
    all3::<H160, R<[u8;12],1>, 1>(s);
    all3::<User, R<[u64;5],1>, 1>(s);
    all3::<H160, R<(bool,bool),1>, 1>(s);
    all3::<Hash32, R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
    all3::<String, R<bool,1>, 1>(s);
    all3::<String, R<[u64;3],1>, 1>(s);
    all3::<u64, R<C<Option<u64>,[u64;4],Vec<[u64;4]>,u64,L1Map<u64,[u64;2]>,[u64;2]>,1>, 1>(s);
    all3::<String, R<[u64;6],1>, 1>(s);
}
#[inline(never)] fn x5(s: &str) {
    all3::<u64, R<C<Vec<[u64;3]>,u64>,1>, 1>(s);
    all3::<u64, R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<u32, R<C<String,L1Map<u64,[u64;4]>,u64>,1>, 1>(s);
    all3::<(u64,H160), R<[u64;9],1>, 1>(s);
    all3::<H160, R<[u64;2],1>, 1>(s);
    all3::<(u64,H160), R<Vec<u64>,1>, 1>(s);
    all3::<Address, R<Date,1>, 1>(s);
    all3::<(u64,Address), R<String,1>, 1>(s);
    all3::<Address, R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<H160, R<L1Map<u64,L1Map<u64,u64>>,1>, 1>(s);
    all3::<User, R<String,1>, 1>(s);
    all3::<H160, R<([u64;2],bool),1>, 1>(s);
    all3::<Hash32, R<(u64,Date),1>, 1>(s);
    all3::<String, R<f64,1>, 1>(s);
    all3::<Hash32, R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
    all3::<u64, R<With<C<Option<u64>,[u64;4],Vec<u64>,[u64;2],Option<Vec<[u64;4]>>,[u64;12]>>,1>, 1>(s);
    all3::<String, R<[u64;5],1>, 1>(s);
    all3::<u64, R<C<Option<Vec<[u64;3]>>,u64>,1>, 1>(s);
    all3::<u64, R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
}
#[inline(never)] fn x6(s: &str) {
    all3::<H160, R<C<BTreeMap<H160,()>,u64>,1>, 1>(s);
    all3::<(u64,H160), R<[u64;4],1>, 1>(s);
    all3::<H160, R<[u64;1],1>, 1>(s);
    all3::<(u64,H160), R<[u64;12],1>, 1>(s);
    all3::<Address, R<[u64;9],1>, 1>(s);
    all3::<(u64,Address), R<[u64;2],1>, 1>(s);
    all3::<Address, R<Vec<u64>,1>, 1>(s);
    all3::<H160, R<L1Map<H160,[u32;23]>,1>, 1>(s);
    all3::<User, R<[u64;2],1>, 1>(s);
    all3::<H160, R<Option<[u64;5]>,1>, 1>(s);
    all3::<Hash32, R<Date,1>, 1>(s);
    all3::<String, R<u64,1>, 1>(s);
    all3::<Hash32, R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<H160, R<(E3,u32,u32,u32,u32),1>, 1>(s);
    all3::<String, R<String,1>, 1>(s);
    all3::<H160, R<C<Option<u64>,Option<String>,u64>,1>, 1>(s);
    all3::<u64, R<(u64,Date),1>, 1>(s);
    all3::<H160, R<C<BTreeMap<u64,u64>,u64>,1>, 1>(s);
    all3::<(u64,H160), R<[u64;3],1>, 1>(s);
}
#[inline(never)] fn x7(s: &str) {
    all3::<H160, R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<(u64,H160), R<[u64;6],1>, 1>(s);
    all3::<Address, R<[u64;4],1>, 1>(s);
    all3::<(u64,Address), R<[u64;1],1>, 1>(s);
    all3::<Address, R<[u64;12],1>, 1>(s);
    all3::<H160, R<L1Map<H160,[u32;19]>,1>, 1>(s);
    all3::<User, R<[u64;1],1>, 1>(s);
    all3::<H160, R<(Choice,u32),1>, 1>(s);
    all3::<Hash32, R<[u64;9],1>, 1>(s);
    all3::<String, R<(Option<String>,[u64;3]),1>, 1>(s);
    all3::<Hash32, R<Vec<u64>,1>, 1>(s);
    all3::<H160, R<(E3,[u64;2]),1>, 1>(s);
    all3::<String, R<[u64;2],1>, 1>(s);
    all3::<u64, R<C<Option<u64>,Option<String>,u64>,1>, 1>(s);
    all3::<u64, R<Date,1>, 1>(s);
    all3::<(u64,u64), R<Vec<[u64;4]>,1>, 1>(s);
    all3::<u64, R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<H160, R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
    all3::<(u64,H160), R<[u64;5],1>, 1>(s);
}
#[inline(never)] fn x8(s: &str) {
    all3::<Address, R<[u64;3],1>, 1>(s);
    all3::<(u64,Address), R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<Address, R<[u64;6],1>, 1>(s);
    all3::<u64, R<(L1Map<u64,u64>,L1Map<u64,u64>,[u64;6]),1>, 1>(s);
    all3::<User, R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<H160, R<(u64,bool),1>, 1>(s);
    all3::<Hash32, R<[u64;4],1>, 1>(s);
    all3::<String, R<Option<String>,1>, 1>(s);
    all3::<Hash32, R<[u64;12],1>, 1>(s);
    all3::<H160, R<(u64,E3),1>, 1>(s);
    all3::<String, R<[u64;1],1>, 1>(s);
    all3::<u32, R<C<Option<u64>,Option<String>,u64>,1>, 1>(s);
    all3::<u64, R<[u64;9],1>, 1>(s);
    all3::<H160, R<C<With<BTreeMap<u64,u64>>,String,String,L1Map<u64,[u64;8]>,[u64;9]>,1>, 1>(s);
    all3::<u64, R<Vec<u64>,1>, 1>(s);
    all3::<H160, R<(u64,Date),1>, 1>(s);
    all3::<(u64,H160), R<String,1>, 1>(s);
    all3::<H160, R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
    all3::<(u64,Address), R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
}
#[inline(never)] fn x9(s: &str) {
    all3::<Address, R<[u64;5],1>, 1>(s);
    all3::<u64, R<(String,L1Map<u64,u64>,[u64;20]),1>, 1>(s);
    all3::<User, R<(L1Map<u64,String>,[u64;1]),1>, 1>(s);
    all3::<H160, R<[u32;9],1>, 1>(s);
    all3::<Hash32, R<[u64;3],1>, 1>(s);
    all3::<Hash32, R<(L1Map<u64,u64>,L1Map<u64,u64>,L1Map<u64,u64>,L1Map<u64,u64>),1>, 1>(s);
    all3::<Hash32, R<[u64;6],1>, 1>(s);
    all3::<H160, R<(E3,u64),1>, 1>(s);
    all3::<String, R<(L1Map<u64,String>,[u64;3]),1>, 1>(s);
    all3::<u8, R<C<Option<u64>,Option<String>,u64>,1>, 1>(s);
    all3::<u64, R<[u64;4],1>, 1>(s);
    all3::<String, R<Vec<D<44>>,1>, 1>(s);
    all3::<u64, R<[u64;12],1>, 1>(s);
    all3::<H160, R<Date,1>, 1>(s);
    all3::<(u64,H160), R<[u64;2],1>, 1>(s);
    all3::<H160, R<C<L1Map<u64,[u64;3]>,L1Map<H160,()>>,1>, 1>(s);
    all3::<(u64,Address), R<(u64,Date),1>, 1>(s);
    all3::<Address, R<String,1>, 1>(s);
    all3::<(u64,Address), R<C<L1Map<u64,[u64;3]>,L1Map<u64,u64>,BTreeMap<u64,u64>>,1>, 1>(s);
}
pub fn exercise_all(s: &str) { x0(s); x1(s); x2(s); x3(s); x4(s); x5(s); x6(s); x7(s); x8(s); x9(s); }
