// Independently authored MIT model; never executes captured code.
use std::env;
fn capacity(c: u64, mutant: &str) -> Option<u64> {
    let n = c.checked_mul(2)?.max(if mutant == "minimum" { 1 } else { 4 });
    let bytes = n.checked_mul(41)?;
    if bytes > i64::MAX as u64 { None } else { Some(n) }
}
fn grow(buf: &mut Vec<u8>, c: usize, h: usize, len: usize, mutant: &str) -> (usize,usize,usize) {
    let n=capacity(c as u64,mutant).unwrap() as usize;
    buf.resize(n*41,0xa5);
    let wrapped=if mutant=="wrap" { h>=c-len } else { h>c-len };
    if !wrapped { return (n,h,0); }
    let tail=c-h; let front=len-tail;
    let move_tail=if mutant=="tie" {tail<front} else {tail<=front};
    let stride=if mutant=="stride" {40} else {41};
    let (src,dst,count,new_head,path)=if move_tail || n-c<front {
        (h,n-tail,tail,if mutant=="head" {h} else {n-tail},1)
    } else {(0,c,front,h,2)};
    let count=if mutant=="truncate" && count>0 { count*stride-1 } else {count*stride};
    let dst=if mutant=="destination" {dst.saturating_sub(1)} else {dst};
    buf.copy_within(src*stride..src*stride+count,dst*stride);
    (n,new_head,path)
}
fn main(){
    let mutant=env::args().nth(1).unwrap_or_default();
    // Capacity/overflow boundary expectations derived separately using u128.
    for c in [0,1,2,3,4,31,32,63,64,65,(i64::MAX as u64/41)/2,
              (i64::MAX as u64/41)/2+1,i64::MAX as u64/41-1,i64::MAX as u64/41] {
        let expected=(2*c as u128).max(4);
        let reference=if expected*41<=i64::MAX as u128 {Some(expected as u64)} else {None};
        assert_eq!(capacity(c,&mutant),reference,"capacity {c}");
    }
    let mut cases=0u64; let mut paths=[0u64;3]; let mut ties=0u64;
    for c in 0usize..=96 {
        for h in 0..c.max(1) {for len in 0..=c {
            let original:Vec<u8>=(0..c*41).map(|k| ((k*73+k/41*11)%251) as u8).collect();
            let n=(2*c).max(4);
            // Independent logical snapshot and expected physical destinations.
            let logical:Vec<Vec<u8>>=(0..len).map(|j|{
                let pos=(h+j)%c; original[pos*41..(pos+1)*41].to_vec()
            }).collect();
            let wrapped=h+len>c;
            let expected_head=if wrapped && 2*(h+len-c)>=len {n-c+h} else {h};
            let mut expected=original.clone();expected.resize(n*41,0xa5);
            for (j,row) in logical.iter().enumerate(){let p=(expected_head+j)%n;expected[p*41..(p+1)*41].copy_from_slice(row);}
            let mut actual=original.clone();let (actual_n,actual_head,path)=grow(&mut actual,c,h,len,&mutant);
            assert_eq!((actual_n,actual_head),(n,expected_head),"header c={c} h={h} len={len}");
            assert_eq!(actual,expected,"physical c={c} h={h} len={len}");
            let expected_path=if !wrapped {0} else if expected_head!=h {1} else {2};
            assert_eq!(path,expected_path,"copy path c={c} h={h} len={len}");
            if wrapped && 2*(h+len-c)==len {ties+=1;}
            paths[path]+=1;cases+=1;
        }}
    }
    assert!(paths.iter().all(|v|*v>0));assert!(ties>0);
    println!("cases={cases} paths={paths:?} ties={ties} capacity_boundaries=14");
}
