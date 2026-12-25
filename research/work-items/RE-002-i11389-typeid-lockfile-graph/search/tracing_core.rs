#[path="typeid.rs"] mod l; use l::*; include!("known.rs");
fn main(){ let k=k();
    let sh=st("tracing_core","callsite::DefaultCallsite",'-',&["interest<callsite","registration<callsite","meta<callsite","next<callsite"]);
    let w=unhex("ebf4b2e9725e7cdd7fbf57da0630677f"); let mut n=0u64;
    let mut cs=vec![]; for v in ["1.1.1","1.1.2","1.1.3","1.2.0"] { for f in subsets(&["restore-state-none","restore-state-bool","std"]) { cs.push((format!("{v}{f:?}"),lib("critical-section",v,&f,&[]),v)); } }
    let mut pa=vec![]; for i in 0..=20 { let v=format!("1.{i}.0"); let mut vs=vec![v]; for p in 1..=3 {vs.push(format!("1.{i}.{p}"));}
        for v in vs { for f in subsets(&["critical-section","default","fallback","require-cas","serde","std","float"]) { let mut d=vec![]; if f.contains(&"serde"){d.push(k.serde)}
            if f.contains(&"critical-section") { for c in &cs { let mut d=d.clone(); d.push(c.1); pa.push((format!("{v}{f:?}+{}",c.0),lib_b("portable-atomic",&v,&f,&[],&d),Some(c.1))); } }
            else { pa.push((format!("{v}{f:?}"),lib_b("portable-atomic",&v,&f,&[],&d),None)); if f.contains(&"serde") { let mut d2=vec![k.core]; pa.push((format!("{v}{f:?}core"),lib_b("portable-atomic",&v,&f,&[],&d2),None)); d2.clear(); } } } } }
    println!("{} {}",pa.len(),cs.len());
    for ov in ["1.21.4","1.21.3","1.20.2"] { for f in subsets(&["alloc","default","std","unstable","atomic-polyfill"]) { let f=plus(&f,&["critical-section","portable-atomic","race"]);
        let u=Unit::new("once_cell",ov,&f,"rel","bc","lib","once_cell");
        for c in &cs { for p in &pa { if p.2.is_some()&&p.2!=Some(c.1){continue} let o=u.m(&[c.1,p.1]);
          for tf in [vec!["once_cell","std"],vec!["default","once_cell","std"]] { n+=1;
            let m=lib("tracing-core","0.1.34",&tf,&[o]); if sh.id(m)==w { println!("tracing-core {tf:?} once_cell {ov} {f:?} {} {} {m:016x}",c.0,p.0); } } } } } }
    println!("{n}");
}
