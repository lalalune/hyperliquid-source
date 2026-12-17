// MIT; independent model of the statically observed #115 row-copy plan.
// No target code is executed, linked, copied into code, or emulated.
use std::env;
type Move = (usize, usize, usize); // destination, source, count in 41-byte rows
fn plan(c:usize,s:usize,d:usize,n:usize)->(usize,Vec<Move>){
    if s==d || n==0 {return (0,vec![])}
    let a=c-s; let b=c-d; let delta=(d+c-s)%c;
    if n<=a {
        if n<=b {(1,vec![(d,s,n)])}
        else if delta<n {(2,vec![(0,s+b,n-b),(d,s,b)])}
        else {(3,vec![(d,s,b),(0,s+b,n-b)])}
    } else if delta<n {
        if n<=b {(4,vec![(d+a,0,n-a),(d,s,a)])}
        else {let k=a-b;(5,vec![(k,0,n-a),(0,c-k,k),(d,s,b)])}
    } else if n<=b {(6,vec![(d,s,a),(d+a,0,n-a)])}
    else {let k=b-a;(7,vec![(d,s,a),(d+a,0,k),(0,k,n-b)])}
}
fn apply(v:&mut [u8],p:&[Move],mutation:&str){
    let mut p=p.to_vec();
    if mutation=="reverse_moves" {p.reverse();}
    let stride=if mutation=="stride40" {40} else {41};
    for (d,s,n) in p {v.copy_within(s*stride..(s+n)*stride,d*stride);}
}
fn initial(c:usize)->Vec<u8>{(0..c*41).map(|i|((i/41*83+i%41*19)%251)as u8).collect()}
fn wrap(x:usize,c:usize,mutation:&str)->usize{
    if if mutation=="strict_wrap" {x>c} else {x>=c} {x-c} else {x}
}
fn insert(v:&mut [u8],c:usize,h:usize,n:usize,i:usize,row:&[u8;41],mutation:&str)->Result<usize,&'static str>{
    if i>n {return Err("index")}
    if n==c {return Err("growth outside model")}
    let front=if mutation=="tie_back" {n-i>i} else {n-i>=i};
    let nh;
    let (s,d,k);
    if front {nh=if h==0 {c-1} else {h-1};s=h;d=nh;k=i;}
    else {nh=h;s=wrap(h+i,c,mutation);d=wrap(h+i+1,c,mutation);k=n-i;}
    let (_,p)=plan(c,s,d,k);apply(v,&p,mutation);
    let selected_head=if mutation=="stale_head" {h} else {nh};
    let slot=wrap(selected_head+i,c,mutation);
    let count=if mutation=="row40" {40} else {41};
    v[slot*41..slot*41+count].copy_from_slice(&row[..count]);
    Ok(nh)
}
fn main(){
    let mutation=env::args().nth(1).unwrap_or_default();
    let mut branches=[0u64;8];let mut copy_cases=0u64;
    // Valid non-cyclic ownership: count plus shorter circular separation <= capacity.
    for c in 1..=32 {for s in 0..c {for d in 0..c {for n in 0..=c {
        let delta=(d+c-s)%c;
        if n+delta.min(c-delta)>c {continue}
        let before=initial(c);let mut expected=before.clone();
        for j in 0..n {let src=(s+j)%c;let dst=(d+j)%c;
            expected[dst*41..dst*41+41].copy_from_slice(&before[src*41..src*41+41]);}
        let (branch,p)=plan(c,s,d,n);let mut actual=before;
        apply(&mut actual,&p,&mutation);assert_eq!(actual,expected,"copy {c} {s} {d} {n}");
        branches[branch]+=1;copy_cases+=1;
    }}}}
    assert!(branches.iter().all(|n|*n>0));
    let mut cases=0u64;let mut front=0u64;let mut back=0u64;let mut ties=0u64;
    let row=[253u8;41];
    for c in [1,2,3,7,16,31,32,33,63,64,65,80] {for h in 0..c {for n in 0..c {for i in 0..=n {
        let before=initial(c);let mut expected=before.clone();
        let expected_head=if i<=n/2 {if h==0 {c-1} else {h-1}} else {h};
        // Independent immutable logical sequence insertion, written into expected physical ownership.
        for j in 0..=n {
            let dst=(expected_head+j)%c;
            if j==i {expected[dst*41..dst*41+41].copy_from_slice(&row);}
            else {let old=if j<i {j} else {j-1};let src=(h+old)%c;
                expected[dst*41..dst*41+41].copy_from_slice(&before[src*41..src*41+41]);}
        }
        let mut actual=before;let nh=insert(&mut actual,c,h,n,i,&row,&mutation).unwrap();
        assert_eq!(nh,expected_head,"head {c} {h} {n} {i}");
        assert_eq!(actual,expected,"insert {c} {h} {n} {i}");
        if i<=n/2 {front+=1}else{back+=1} if i==n-i {ties+=1} cases+=1;
    }}}}
    let mut v=initial(3);let before=v.clone();
    assert_eq!(insert(&mut v,3,0,1,2,&row,&mutation),Err("index"));assert_eq!(v,before);
    assert_eq!(insert(&mut v,3,0,3,1,&row,&mutation),Err("growth outside model"));assert_eq!(v,before);
    println!("{{\"copy_cases\":{copy_cases},\"helper_paths\":{branches:?},\"insert_cases\":{cases},\"prefix\":{front},\"suffix\":{back},\"ties\":{ties},\"rejected_outside_model\":2}}");
}
