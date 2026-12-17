#[path="fields/fq.rs"]
mod fq;
#[path="fields/fr.rs"]
mod fr;
#[no_mangle]
pub fn fq_assign(a:&mut fq::Fq,b:&fq::Fq){*a *= b}
#[no_mangle]
pub fn fr_assign(a:&mut fr::Fr,b:&fr::Fr){*a *= b}
#[no_mangle]
pub fn fq_mul(a:fq::Fq,b:&fq::Fq)->fq::Fq{a*b}
