// Independently authored MIT model. Opaque hashes; no captured code is executed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Row { id: usize, hash: u64, bytes: [u8;104] }
#[derive(Default, Debug)]
struct Counts { keep: usize, swap: usize, moved: usize, steps: usize }
const EMPTY:u8=255;
const PENDING:u8=128;
fn groups(hash:u64,b:usize)->impl Iterator<Item=Vec<usize>> {
    (0..(b/16).max(1)).map(move |j| {
        let p=(hash as usize).wrapping_add(16*j*(j+1)/2)&(b-1);
        (0..b.min(16)).map(|k|(p+k)&(b-1)).collect()
    })
}
fn found(id:usize, hash:u64, ctrl:&[u8], rows:&[Option<Row>])->bool {
    for g in groups(hash,ctrl.len()) {
        if g.iter().any(|&i|ctrl[i]==(hash>>57) as u8 && rows[i].as_ref().map(|r|r.id)==Some(id)) { return true; }
        if g.iter().any(|&i|ctrl[i]==EMPTY) { return false; }
    }
    false
}
fn run(input:&[Option<Row>], mutant:u8)->Result<Counts,&'static str> {
    let b=input.len(); let mask=b-1;
    let mut rows=input.to_vec();
    let mut ctrl:Vec<u8>=rows.iter().map(|r|if r.is_some(){PENDING}else{EMPTY}).collect();
    let mut expected:Vec<Row>=input.iter().flatten().cloned().collect(); expected.sort();
    let n=expected.len(); let mut c=Counts::default();
    for i in 0..b {
        while ctrl[i]==PENDING {
            c.steps+=1; if c.steps>n {return Err("pending rank did not decrease");}
            let row=rows[i].clone().ok_or("pending without row")?;
            let p=(row.hash as usize)&mask;
            let dest=groups(row.hash,b).flat_map(|g|g.into_iter()).find(|&k|ctrl[k]>=128).ok_or("probe exhausted")?;
            let same=if mutant==1 {i/16==dest/16} else {((i.wrapping_sub(p)^dest.wrapping_sub(p))&mask)<16};
            let before=ctrl.iter().filter(|&&x|x==PENDING).count();
            let full:Vec<usize>=(0..b).filter(|&k|ctrl[k]<128).collect();
            if same {ctrl[i]=(row.hash>>57) as u8;c.keep+=1;}
            else {
                let empty=ctrl[dest]==EMPTY;
                ctrl[dest]=(row.hash>>57) as u8;
                if empty {
                    rows[dest]=Some(row);
                    if mutant!=4 {ctrl[i]=EMPTY; rows[i]=None;}
                    c.moved+=1;
                } else {
                    if mutant==2 {rows[dest]=Some(row);} else {rows.swap(i,dest);}
                    c.swap+=1;
                    if mutant==3 {ctrl[i]=EMPTY; rows[i]=None;}
                }
            }
            if ctrl.iter().filter(|&&x|x==PENDING).count()+1!=before {return Err("pending rank");}
            if full.iter().any(|&k|ctrl[k]>=128) {return Err("finalized bucket cleared");}
            let mut live:Vec<Row>=(0..b).filter(|&k|ctrl[k]!=EMPTY).filter_map(|k|rows[k].clone()).collect(); live.sort();
            if live!=expected {return Err("row ownership");}
            for k in 0..b {if ctrl[k]<128 {
                let r=rows[k].as_ref().ok_or("full without row")?;
                if !found(r.id,r.hash,&ctrl,&rows) {return Err("lookup hidden by earlier empty");}
            }}
        }
    }
    if c.steps!=n || ctrl.contains(&PENDING) {return Err("unfinished scan");}
    for r in &expected {if !found(r.id,r.hash,&ctrl,&rows) {return Err("final lookup");}}
    Ok(c)
}
fn row(id:usize,hash:u64)->Row {
    let mut bytes=[0u8;104];
    for (k,v) in bytes.iter_mut().enumerate(){*v=(id.wrapping_mul(73).wrapping_add(k*29)) as u8;}
    Row{id,hash,bytes}
}
fn next(s:&mut u64)->u64 {*s=s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);*s}
fn main(){
    let mut total=0; let mut counts=Counts::default(); let mut rejected=[false;4]; let mut witnesses=Vec::new();
    let mut check=|v:Vec<Option<Row>>|{
        let c=run(&v,0).expect("positive model invariant");
        counts.keep+=c.keep;counts.swap+=c.swap;counts.moved+=c.moved;counts.steps+=c.steps;total+=1;
        for m in 1..=4 {if !rejected[m-1] {if let Err(why)=run(&v,m as u8) {
            rejected[m-1]=true;
            witnesses.push(format!("mutant {}: {}; B={}; rows={:?}",m,why,v.len(),v.iter().enumerate().filter_map(|(i,r)|r.as_ref().map(|r|(i,r.id,r.hash))).collect::<Vec<_>>()));
        }}}
    };
    // All zero/one/two-row placements and all low-hash residues at B=4,8.
    for b in [4usize,8] {
        check(vec![None;b]);
        for i in 0..b {for h in 0..b {
            let mut v=vec![None;b];v[i]=Some(row(0,h as u64));check(v);
            for j in i+1..b {for g in 0..b {
                let mut v=vec![None;b];v[i]=Some(row(0,h as u64));v[j]=Some(row(1,(g as u64)|(127<<57)));check(v);
            }}
        }}
    }
    let mut seed=3918u64;
    for b in [16usize,32,64,128,256] {for case in 0..500 {
        let limit=(b/8*7)/2; let n=case%(limit+1);
        let mut v=vec![None;b]; let mut slots:Vec<usize>=(0..b).collect();
        for k in (1..b).rev(){let j=(next(&mut seed) as usize)%(k+1);slots.swap(k,j);}
        for id in 0..n {
            let h=next(&mut seed);
            let low=match case%4 {0=>b-1,1=>0,2=>15,_=>(h as usize)&(b-1)};
            v[slots[id]]=Some(row(id,(h&!((b-1) as u64))|low as u64));
        }
        check(v);
    }}
    assert!(counts.swap>0 && counts.moved>0 && counts.keep>0);
    assert!(rejected.iter().all(|x|*x),"missing negative witness: {:?}",rejected);
    println!("PASS {total} tables; {:?}; four semantic corruptions rejected",counts);
    for w in witnesses {println!("{w}");}
}
