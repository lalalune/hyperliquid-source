// Which build is z_forks/hyper-fork? Every hyper 0.14.x, feature set, itoa and socket2 version below, compared with the TypeId table of #115.
mod typeid; use typeid::*; // typeid.rs of RE-002-i11389-typeid-lockfile-graph and `path_unit`
include!("../../RE-002-i11389-typeid-lockfile-graph/search/known.rs"); include!("../../RE-002-i11389-typeid-http-stack/search/graph.rs");
fn main(){ let k=k(); let f=g(&k);
  assert_eq!(path_unit("inn","1.2.3",&[],"z_forks/in").m(&[]),0x32918c1976b9585d);
  assert_eq!(path_unit("hyper","0.14.16",&["a"],"z_forks/hy").m(&[0x32918c1976b9585d]),0x45281fbc548b8fb4);
  let tbl:Vec<[u8;16]>=std::fs::read_to_string("research/work-items/RE-002-node115-cargo-metadata-oracle/target-ids.txt").unwrap().lines().map(|x|unhex(x.split(' ').next().unwrap())).collect();
  let mut it=vec![("itoa 1.0.11".to_string(),k.itoa)]; for p in 0..9 { for g in [vec![],vec!["default","std"],vec!["default","i128","std"],vec!["i128"],vec!["std"],vec!["i128","std"]] { let v=format!("0.4.{p}"); it.push((format!("itoa {v} {g:?}"),lib("itoa",&v,&g,&[]))); } }
  let mut so=vec![("socket2 0.5.7".to_string(),lib("socket2","0.5.7",&["all"],&[k.libc])),("socket2 0.6.4".to_string(),k.socket)]; for p in 0..11 { for g in [vec!["all"],vec![]] { let v=format!("0.4.{p}"); so.push((format!("socket2 {v} {g:?}"),lib("socket2",&v,&g,&[k.libc]))); } }
  let ha=lib_b("httparse","1.9.4",&["default","std"],&[],&[]); let hd=lib("httpdate","1.0.3",&[],&[]); let want=lib("want","0.3.1",&[],&[lib("try-lock","0.2.5",&[],&[])]);
  let sh=st("hyper","ext::HeaderCaseMap",'f',&["0<ext"]); let mut c=0u64;
  // optional extra dependencies of a patched manifest
  let ex:Vec<(&str,Vec<u64>)>=vec![("",vec![]),("log",vec![f.log]),("serde",vec![k.serde]),("serde_json",vec![f.sj]),("libc",vec![k.libc]),("once_cell",vec![lib("once_cell","1.21.4",&["alloc","critical-section","default","portable-atomic","race","std"],&[lib("critical-section","1.2.0",&[],&[]),lib_b("portable-atomic","1.10.0",&[],&[],&[])])])];
  let vers:Vec<String>=std::iter::once(16).chain((0..33).filter(|x|*x!=16)).map(|x|format!("0.14.{x}")).collect();
  for v in &vers { for fs in subsets(&["client","default","ffi","full","http1","http2","nightly","runtime","server","stream","tcp"]) {
    let h=|x:&str|fs.contains(&x); if !h("client")||!h("tcp")||(h("full")&&!(h("http1")&&h("http2")&&h("server")&&h("stream")&&h("runtime"))) {continue}
    let mut g=fs.clone(); let mut b=vec![k.bytes,f.chan,f.core,f.fu,k.http,f.hb,ha,hd,k.ppl,k.tokio,f.ts,f.tr,want];
    if h("http2"){g.push("h2")} if h("ffi"){g.push("libc");b.push(k.libc)} g.push("socket2");
    for h2 in [true,false] { if h("http2")&&!h2{continue} let mut b=b.clone(); let mut g=g.clone(); if h2{b.push(f.h2); if !h("http2"){g.push("h2")}}
    let u=path_unit("hyper",v,&g,"z_forks/hyper-fork");
    for i in &it { for s in &so { for e in &ex { let mut d=b.clone(); d.push(i.1); d.push(s.1); d.extend(&e.1); let m=u.m(&d); c+=1; let t=sh.id(m); if tbl.contains(&t){println!("HIT {m:016x} {v} {g:?} {} {} extra {} {}",i.0,s.0,e.0,hx(&t))} } } } } } }
  println!("builds {c}"); }
