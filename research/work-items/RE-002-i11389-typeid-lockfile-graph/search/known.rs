// units proven so far
pub struct K { pub um:u64,pub pm:u64,pub qu:u64,pub syn3:u64,pub sd:u64,pub core:u64,pub serde:u64,pub bytes:u64,pub libc:u64,pub cfgif:u64,pub fnv:u64,pub itoa:u64,pub http:u64,pub ppl:u64,pub socket:u64,pub tokio:u64 }
pub fn k()->K{
    let um=hlib("unicode-ident","1.0.12",&[],&[]); let pm=hlib_b("proc-macro2","1.0.101",&["default","proc-macro"],&[um]); let qu=hlib("quote","1.0.36",&["default","proc-macro"],&[pm]);
    let syn3=hlib("syn","3.0.3",&["clone-impls","default","derive","parsing","printing","proc-macro","full"],&[um,pm,qu]);
    let sd=hproc("serde_derive","1.0.229",&["default"],&[pm,qu,syn3]);
    let core=lib_b("serde_core","1.0.229",&["alloc","result","std","rc"],&[],&[]);
    let serde=lib_b("serde","1.0.229",&["alloc","default","derive","rc","serde_derive","std"],&[],&[core,sd]);
    let bytes=lib("bytes","1.11.1",&["default","serde","std"],&[serde]);
    let libc=lib_b("libc","0.2.186",&["default","std"],&[],&[]); let cfgif=lib("cfg-if","1.0.4",&[],&[]);
    let fnv=lib("fnv","1.0.7",&["default","std"],&[]); let itoa=lib("itoa","1.0.11",&[],&[]);
    let http=lib("http","0.2.12",&[],&[bytes,fnv,itoa]);
    let ppl=lib("pin-project-lite","0.2.14",&[],&[]);
    let la=lib("lock_api","0.4.14",&["atomic_usize","default"],&[lib("scopeguard","1.2.0",&[],&[])]);
    let sm=lib("smallvec","1.13.2",&["const_generics","const_new","serde","union"],&[serde]);
    let plc=lib_b("parking_lot_core","0.9.12",&[],&[],&[cfgif,libc,sm]); let pl=lib("parking_lot","0.12.3",&["default"],&[la,plc]);
    let socket=lib("socket2","0.6.4",&["all"],&[libc]);
    let tokio=lib("tokio","1.53.1",&["bytes","default","fs","full","io-std","io-util","libc","macros","mio","net","parking_lot","process","rt","rt-multi-thread","signal","signal-hook-registry","socket2","sync","time","tokio-macros"],
        &[bytes,libc,pl,lib("mio","1.2.2",&["net","os-ext","os-poll"],&[libc]),ppl,lib("signal-hook-registry","1.4.2",&[],&[libc]),socket,hproc("tokio-macros","2.7.2",&[],&[pm,qu,syn3])]);
    assert_eq!(http,0x635df6f9d13670e4); assert_eq!(tokio,0x5ee94ad16a6ba172);
    K{um,pm,qu,syn3,sd,core,serde,bytes,libc,cfgif,fnv,itoa,http,ppl,socket,tokio}
}
pub fn subsets<'a>(o:&[&'a str])->Vec<Vec<&'a str>>{(0..1u32<<o.len()).map(|b|o.iter().enumerate().filter(|(i,_)|b>>i&1==1).map(|x|*x.1).collect()).collect()}
pub fn plus<'a>(a:&[&'a str],b:&[&'a str])->Vec<&'a str>{let mut v=a.to_vec();v.extend_from_slice(b);v}
