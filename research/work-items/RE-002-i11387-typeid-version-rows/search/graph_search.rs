// Search a cargo unit graph with alternative versions and features for builds that give a TypeId of node #115.
// Args: graph.tsv vars.txt threads target-ids.txt (../../RE-002-node115-cargo-metadata-oracle/target-ids.txt)
// graph: uid name ver feats prof mode lto kind target deps ; ver/feats may be "$NAME" (variable). deps: uid or uid?feature (only when the unit has that feature)
// vars: NAME=alt|alt ; T<TAB>uid<TAB>shape text: crate;path;s|e;nonex;Variant:ctor:field,field;...
#[path = "../../RE-002-i11389-typeid-lockfile-graph/search/typeid.rs"]
mod typeid;
use typeid::*;
use std::collections::*;
struct U{uid:String,name:String,v:usize,f:usize,prof:String,lto:String,kind:String,target:String,deps:Vec<(usize,Option<String>)>}
struct C{us:Vec<U>,vars:Vec<(String,Vec<String>)>,ts:Vec<(usize,Vec<usize>)>,shapes:Vec<Shape>,tg:HashSet<[u8;16]>}
fn var(vars:&mut Vec<(String,Vec<String>)>,s:&str)->usize{ if let Some(n)=s.strip_prefix('$'){ if let Some(i)=vars.iter().position(|x|x.0==n){return i} panic!("no var {n}") } let k=format!("={s}"); if let Some(i)=vars.iter().position(|x|x.0==k){return i} vars.push((k,vec![s.to_string()])); vars.len()-1 }
fn go(c:&C,i:usize,ch:&mut Vec<usize>,val:&mut Vec<u64>,cache:&mut HashMap<(usize,usize,usize),Unit>,id:usize,th:usize,cnt:&mut (u64,u64),split:usize){
  if i==c.us.len(){return}
  let u=&c.us[i];
  let vs:Vec<usize>=if ch[u.v]==usize::MAX{(0..c.vars[u.v].1.len()).collect()}else{vec![ch[u.v]]}; let (ov,of)=(ch[u.v],ch[u.f]);
  for v in vs{ ch[u.v]=v; let fs:Vec<usize>=if ch[u.f]==usize::MAX{(0..c.vars[u.f].1.len()).collect()}else{vec![ch[u.f]]}; for f in fs{ ch[u.f]=f;
     if i==split{cnt.1+=1; if cnt.1 as usize%th!=id{continue}}
     let feats=&c.vars[u.f].1[f]; let key=(i,v,f); let fl:Vec<&str>=feats.split(',').filter(|x|!x.is_empty()).collect();
     if !cache.contains_key(&key){ cache.insert(key,Unit::new(&u.name,&c.vars[u.v].1[v],&fl,&u.prof,&u.lto,&u.kind,&u.target)); }
     let d:Vec<u64>=u.deps.iter().filter(|x|x.1.as_ref().map_or(true,|q|fl.contains(&q.as_str()))).map(|x|val[x.0]).collect();
     val[i]=cache[&key].m(&d);
     for (tu,sh) in &c.ts{ if *tu==i{ cnt.0+=1; for s in sh{ let t=c.shapes[*s].id(val[i]); if c.tg.contains(&t){ let mut o=format!("HIT {} {} {:016x} {}",c.shapes[*s].krate,c.shapes[*s].path,val[i],hx(&t)); for (k,x) in c.vars.iter().enumerate(){ if ch[k]!=usize::MAX&&x.1.len()>1{o+=&format!(" {}={}",x.0,x.1[ch[k]]);} } println!("{o}"); } } } }
     go(c,i+1,ch,val,cache,id,th,cnt,split);
     ch[u.f]=of; } ch[u.f]=of; ch[u.v]=ov; }
}
fn leak(s:&str)->&'static str{Box::leak(s.to_string().into_boxed_str())}
fn main(){ let a:Vec<String>=std::env::args().collect(); let mut vars=vec![]; let mut tt=vec![];
  for l in std::fs::read_to_string(&a[2]).unwrap().lines(){ if l.trim().is_empty()||l.starts_with("//"){continue} if l.starts_with("T\t"){let p:Vec<&str>=l.split('\t').collect(); tt.push((p[1].to_string(),p[2].to_string()));continue} let (n,x)=l.split_once('=').unwrap(); vars.push((n.to_string(),x.split('|').map(|y|y.to_string()).collect::<Vec<_>>())); }
  let mut us:Vec<U>=vec![]; for l in std::fs::read_to_string(&a[1]).unwrap().lines(){ let r:Vec<&str>=l.split('\t').collect(); let v=var(&mut vars,r[2]); let f=var(&mut vars,&format!("{}{}",if r[3].starts_with('$'){""}else{"F:"},r[3]).replace("F:","")); 
    let deps=r[9].split(',').filter(|x|!x.is_empty()).map(|x|{let (d,q)=match x.split_once('?'){Some((d,q))=>(d,Some(q.to_string())),None=>(x,None)}; (us.iter().position(|u|u.uid==d).unwrap_or_else(||panic!("dep {d}")),q)}).collect(); us.push(U{uid:r[0].into(),name:r[1].into(),v,f,prof:r[4].into(),lto:r[6].into(),kind:r[7].into(),target:r[8].into(),deps}); }
  let mut shapes=vec![]; let mut ts:Vec<(usize,Vec<usize>)>=vec![]; for (u,s) in tt{ let i=us.iter().position(|x|x.uid==u).unwrap(); let p:Vec<&str>=s.split(';').collect(); let vv:Vec<(&'static str,char,Vec<&'static str>)>=p[4..].iter().map(|v|{let q:Vec<&str>=v.splitn(3,':').collect();(leak(q[0]),q[1].chars().next().unwrap(),q.get(2).map_or(vec![],|f|f.split(',').filter(|x|!x.is_empty()).map(leak).collect()))}).collect();
    shapes.push(Shape{krate:leak(p[0]),path:leak(p[1]),en:p[2]=="e",nonex:p[3].parse().unwrap(),vars:vv}); ts.push((i,vec![shapes.len()-1])); }
  let th:usize=a[3].parse().unwrap(); let mut seen=HashSet::new(); let mut best=(0,0); let mut cum=1usize; for (i,u) in us.iter().enumerate(){ let mut n=1; for x in [u.v,u.f]{ if seen.insert(x){n*=vars[x].1.len();} } cum*=n; if cum>=64&&best.1==0{best=(i,cum);} } println!("combinations {cum} split at unit {}",best.0);
  let c=C{us,vars,ts,shapes,tg:std::fs::read_to_string(&a[4]).unwrap().lines().map(|x|unhex(&x[..32])).collect()}; let c=&c;
  std::thread::scope(|s|{ for id in 0..th{ s.spawn(move||{ let mut cnt=(0,0); let mut ch=vec![usize::MAX;c.vars.len()]; let mut val=vec![0;c.us.len()]; go(c,0,&mut ch,&mut val,&mut HashMap::new(),id,if best.1==0{1}else{th},&mut cnt,if best.1==0{usize::MAX}else{best.0}); println!("t{id} {} targets tested",cnt.0); }); if best.1==0{break} } });
}
