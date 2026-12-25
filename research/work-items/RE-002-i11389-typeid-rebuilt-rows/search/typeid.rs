#![allow(dead_code)]
use std::convert::TryInto;
// cargo 1.95.0 -C metadata and rustc 1.95.0 TypeId, recomputed without either tool.
pub fn sip(data: &[u8]) -> (u64, u64) {
    let (mut a, mut b, mut c, mut d) = (0x736f6d6570736575u64, 0x646f72616e646f6du64 ^ 0xee, 0x6c7967656e657261u64, 0x7465646279746573u64);
    macro_rules! r { () => {{
        a = a.wrapping_add(b); c = c.wrapping_add(d); b = b.rotate_left(13) ^ a; d = d.rotate_left(16) ^ c; a = a.rotate_left(32);
        c = c.wrapping_add(b); a = a.wrapping_add(d); b = b.rotate_left(17) ^ c; d = d.rotate_left(21) ^ a; c = c.rotate_left(32);
    }} }
    let mut it = data.chunks_exact(8);
    for w in &mut it { let w = u64::from_le_bytes(w.try_into().unwrap()); d ^= w; r!(); a ^= w; }
    let mut t = [0u8; 8]; let rem = it.remainder(); t[..rem.len()].copy_from_slice(rem); t[7] = data.len() as u8;
    let w = u64::from_le_bytes(t); d ^= w; r!(); a ^= w;
    c ^= 0xee; r!(); r!(); r!(); let lo = a ^ b ^ c ^ d;
    b ^= 0xdd; r!(); r!(); r!();
    (lo, a ^ b ^ c ^ d)
}
fn s(o: &mut Vec<u8>, t: &str) { o.extend_from_slice(t.as_bytes()); o.push(0xff); }
fn n(o: &mut Vec<u8>, v: u64) { o.extend_from_slice(&v.to_le_bytes()); }
const URL: &str = "https://github.com/rust-lang/crates.io-index";
const VV: [&str; 7] = ["rustc 1.95.0 (59807616e 2026-04-14)", "binary: rustc", "commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860",
    "commit-date: 2026-04-14", "host: x86_64-unknown-linux-gnu", "release: 1.95.0", "LLVM version: 22.1.2"];
#[derive(Clone)]
pub struct Unit { pre: Vec<u8> }
impl Unit {
    /// profile: rel|host|run|runhost, lto: bc|both|obj, kind: lib|rlib|proc|cb
    pub fn new(name: &str, ver: &str, feats: &[&str], profile: &str, lto: &str, kind: &str, target: &str) -> Unit {
        let mut f: Vec<&str> = feats.iter().copied().filter(|x| !x.is_empty()).collect(); f.sort(); f.dedup();
        let nob = ver.split('+').next().unwrap(); let build = ver.split_once('+').map(|x| x.1).unwrap_or("");
        let core = nob.split('-').next().unwrap(); let pre = nob.get(core.len() + 1..).unwrap_or("");
        let mut o = vec![2u8]; s(&mut o, name); for x in core.split('.') { n(&mut o, x.parse().unwrap()); }
        s(&mut o, pre); s(&mut o, build); o.push(2); s(&mut o, URL);
        n(&mut o, f.len() as u64); for x in &f { s(&mut o, x); }
        let run = profile.starts_with("run");
        s(&mut o, if profile.ends_with("host") { "0" } else { "3" });
        if run { o.extend([1, 0]); } else { o.push(2); s(&mut o, "thin"); }
        o.extend([0; 4]); o.extend([0, !run as u8, 0]); o.extend([0, 0, 1]); s(&mut o, if run { "debuginfo" } else { "symbols" });
        n(&mut o, 0); o.push(0);
        o.push(if run { 6 } else { 1 }); o.push(match lto { "bc" => 2, "both" => 3, _ => 4 });
        n(&mut o, 0); s(&mut o, target);
        match kind { "lib" => { o.push(0); n(&mut o, 1); o.push(1) } "rlib" => { o.push(0); n(&mut o, 1); o.push(2) }
            "proc" => { o.push(0); n(&mut o, 1); o.push(6) } _ => o.push(6) }
        for v in VV { s(&mut o, v); } o.push(0);
        Unit { pre: o }
    }
    pub fn m(&self, deps: &[u64]) -> u64 {
        let mut d = deps.to_vec(); d.sort(); let mut b = Vec::with_capacity(self.pre.len() + 8 + 8 * d.len());
        b.extend_from_slice(&self.pre); n(&mut b, d.len() as u64); for x in d { n(&mut b, x); }
        let (l, h) = sip(&b); l.wrapping_mul(3).wrapping_add(h)
    }
}
pub fn lib(name: &str, ver: &str, f: &[&str], deps: &[u64]) -> u64 { Unit::new(name, ver, f, "rel", "bc", "lib", &name.replace('-', "_")).m(deps) }
/// Library for the target with a build script: (build-script deps) -> run -> lib.
pub fn lib_b(name: &str, ver: &str, f: &[&str], bdeps: &[u64], deps: &[u64]) -> u64 {
    let cb = Unit::new(name, ver, f, "host", "obj", "cb", "build-script-build").m(bdeps);
    let run = Unit::new(name, ver, f, "run", "obj", "cb", "build-script-build").m(&[cb]);
    let mut d = deps.to_vec(); d.push(run); lib(name, ver, f, &d)
}
pub fn hlib(name: &str, ver: &str, f: &[&str], deps: &[u64]) -> u64 { Unit::new(name, ver, f, "host", "obj", "lib", &name.replace('-', "_")).m(deps) }
pub fn hproc(name: &str, ver: &str, f: &[&str], deps: &[u64]) -> u64 { Unit::new(name, ver, f, "host", "obj", "proc", &name.replace('-', "_")).m(deps) }
pub fn hrun(name: &str, ver: &str, f: &[&str], bdeps: &[u64]) -> u64 {
    let cb = Unit::new(name, ver, f, "host", "obj", "cb", "build-script-build").m(bdeps);
    Unit::new(name, ver, f, "runhost", "obj", "cb", "build-script-build").m(&[cb])
}
pub fn hlib_b(name: &str, ver: &str, f: &[&str], deps: &[u64]) -> u64 { let mut d = deps.to_vec(); d.push(hrun(name, ver, f, &[])); hlib(name, ver, f, &d) }
pub fn hproc_b(name: &str, ver: &str, f: &[&str], bdeps: &[u64], deps: &[u64]) -> u64 { let mut d = deps.to_vec(); d.push(hrun(name, ver, f, bdeps)); hproc(name, ver, f, &d) }

pub fn scid(name: &str, meta: u64) -> u64 {
    let mut o = Vec::with_capacity(96); s(&mut o, name); o.extend_from_slice(b"metadata"); n(&mut o, 16);
    o.extend_from_slice(format!("{meta:016x}").as_bytes()); o.extend_from_slice(b"lib1.95.0 (59807616e 2026-04-14)"); sip(&o).0
}
fn child(p: u64, kind: u8, name: Option<&str>) -> u64 {
    let mut o = Vec::with_capacity(64); n(&mut o, p); o.push(kind); if let Some(x) = name { s(&mut o, x); } o.extend([0; 4]); sip(&o).0
}
/// Definition shape of a non-generic ADT. `path` is a::b::T. fields: "name" (pub) or "name<mod::path" (restricted; "name<" = crate root).
pub struct Shape { pub krate: &'static str, pub path: &'static str, pub en: bool, pub nonex: u8, pub vars: Vec<(&'static str, char, Vec<&'static str>)> }
pub fn st(krate: &'static str, path: &'static str, ctor: char, f: &[&'static str]) -> Shape {
    Shape { krate, path, en: false, nonex: 0, vars: vec![(path.rsplit("::").next().unwrap(), ctor, f.to_vec())] }
}
pub fn en(krate: &'static str, path: &'static str, v: &[(&'static str, char, &[&'static str])]) -> Shape {
    Shape { krate, path, en: true, nonex: 0, vars: v.iter().map(|x| (x.0, x.1, x.2.to_vec())).collect() }
}
impl Shape {
    pub fn id(&self, meta: u64) -> [u8; 16] { self.id_sc(scid(self.krate, meta)) }
    pub fn id_sc(&self, sc: u64) -> [u8; 16] {
        let walk = |p: &str| { let mut a = sc; for x in p.split("::") { if !x.is_empty() { a = child(a, 5, Some(x)); } } a };
        let t = walk(self.path); let mut b = Vec::with_capacity(512);
        n(&mut b, sc); n(&mut b, t); n(&mut b, self.vars.len() as u64);
        for (i, (nm, ctor, fs)) in self.vars.iter().enumerate() {
            let vd = if self.en { child(t, 5, Some(nm)) } else { t };
            n(&mut b, sc); n(&mut b, vd);
            if *ctor == '-' { b.push(0) } else { b.push(1); b.push((*ctor == 'c') as u8); n(&mut b, sc); n(&mut b, child(vd, 10, None)); }
            n(&mut b, nm.len() as u64); b.extend_from_slice(nm.as_bytes()); b.push(1); b.extend_from_slice(&(i as u32).to_le_bytes());
            n(&mut b, fs.len() as u64);
            for f in fs {
                let (fname, vis) = match f.split_once('<') { Some((x, y)) => (x, Some(y)), None => (*f, None) };
                n(&mut b, sc); n(&mut b, child(vd, 6, Some(fname))); n(&mut b, fname.len() as u64); b.extend_from_slice(fname.as_bytes());
                match vis { None => b.push(0), Some(p) => { b.push(1); n(&mut b, sc); n(&mut b, walk(p)); } }
                b.extend([1, 0]);
            }
            b.push(0); b.push(if self.nonex & 1 != 0 { 1 } else { 0 });
        }
        let mut fl: u16 = if self.en { 1 } else { 4 | if self.vars[0].1 != '-' { 8 } else { 0 } };
        if self.nonex & 2 != 0 { fl |= NONEX_BIT; }
        b.extend_from_slice(&fl.to_le_bytes()); b.extend([0; 5]); n(&mut b, sc.wrapping_mul(3).wrapping_add(t));
        let a = sip(&b); let e = sip(&0u64.to_le_bytes());
        let mut o = [0u8; 33]; o[0] = 5; for (i, x) in [a.0, a.1, e.0, e.1].iter().enumerate() { o[1 + 8 * i..9 + 8 * i].copy_from_slice(&x.to_le_bytes()); }
        let k = sip(&o); let mut p = [0u8; 16]; p[..8].copy_from_slice(&k.0.to_le_bytes()); p[8..].copy_from_slice(&k.1.to_le_bytes());
        let k = sip(&p); p[..8].copy_from_slice(&k.0.to_le_bytes()); p[8..].copy_from_slice(&k.1.to_le_bytes()); p
    }
}
pub static NONEX_BIT: u16 = 1 << 8;
pub fn hx(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
pub fn unhex(t: &str) -> [u8; 16] { let mut o = [0; 16]; for i in 0..16 { o[i] = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap(); } o }
/// A library of a path dependency: the source id is the kind byte 1 and the path below the workspace root.
pub fn path_unit(name:&str,ver:&str,feats:&[&str],path:&str)->Unit { let mut u=Unit::new(name,ver,feats,"rel","bc","lib",&name.replace('-',"_"));
  let mut a=vec![2u8]; s(&mut a,URL); let mut b=vec![1u8]; s(&mut b,path); let i=u.pre.windows(a.len()).position(|w|w==&a[..]).unwrap(); u.pre.splice(i..i+a.len(),b); u }
