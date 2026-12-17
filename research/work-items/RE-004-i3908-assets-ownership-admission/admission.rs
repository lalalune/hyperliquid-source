// Independently authored arithmetic projection, MIT. No target code linked.
use std::io::{self, Read, Write};
const SCALE:u128=100_000_000_000_000;
fn project(a:u64,b:u64,c:u64,d:u64)->[u64;6] {
    let p=u128::from(a)*u128::from(b);
    let q=u128::from(c)*u128::from(d);
    let floor_p=p/SCALE;
    let floor_q=q/SCALE;
    let shown_p=u64::try_from(floor_p).ok();
    let shown_q=u64::try_from(floor_q).ok();
    let ceil_p=p.div_ceil(SCALE);
    let ratio=if ceil_p>u64::MAX as u128 || (a==0 && ceil_p!=0) || shown_q.is_none() {
        None
    } else if floor_q==0 {Some(0)} else {
        u64::try_from(ceil_p*SCALE/floor_q).ok().map(|x| x.min(SCALE as u64))
    };
    [shown_p.is_some() as u64,shown_p.unwrap_or(0),shown_q.is_some() as u64,shown_q.unwrap_or(0),if ratio.is_some(){1}else{2},ratio.unwrap_or(0)]
}
fn main(){
    let mut input=Vec::new();io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len()%32,0);let mut out=io::BufWriter::new(io::stdout().lock());
    for row in input.chunks_exact(32){
        let mut x=[0u64;4];for (i,v) in x.iter_mut().enumerate(){*v=u64::from_le_bytes(row[i*8..i*8+8].try_into().unwrap());}
        for v in project(x[0],x[1],x[2],x[3]){out.write_all(&v.to_le_bytes()).unwrap();}
    }
}
