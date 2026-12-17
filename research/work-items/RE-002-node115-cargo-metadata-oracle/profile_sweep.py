"""Build shlex 1.3.0 + rustc-hex 2.1.0 under 2,400 release profiles and look for the two #115 TypeIds (log: profile-sweep.log)."""
import itertools,os,subprocess,sys
import threading,queue
T=os.environ.get("TMPDIR","/tmp")+"/profile-sweep"; os.makedirs(T+"/l2/src",exist_ok=True)
MAIN = """use std::any::TypeId;
fn p<T: ?Sized + \x27static>(n: &str) {
    let b: [u8; 16] = unsafe { std::mem::transmute(TypeId::of::<T>()) };
    println!("{n} {}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
}
fn main() {
    p::<shlex::QuoteError>("shlex::QuoteError");
    p::<rustc_hex::FromHexError>("rustc_hex::FromHexError");
}
"""
TOML = """[package]
name = "l2"
version = "0.1.0"
edition = "2021"
[dependencies]
shlex = "=1.3.0"
rustc-hex = { version = "=2.1.0", default-features = false, features = ["std"] }
"""
open(T+"/l2/src/main.rs","w").write(MAIN); open(T+"/l2/Cargo.toml","w").write(TOML)
subprocess.run(["cargo","+1.95.0","generate-lockfile"],cwd=T+"/l2",check=True)
want={"78fc1d8e208bf91ab0918070417f0274","0dcad6edd425eea17df3976bddda1337"}
L=["thin","fat","true","false","off"]; C=[None,"1","16"]; D=[None,"1","2","line-tables-only","limited"]; S=[None,"symbols","debuginfo","none"]; I=[None,"true"]; G=[None,"x86_64-unknown-linux-gnu"]; A=["true","false"]
jobs=queue.Queue()
for c in itertools.product(I,A,L,C,D,S,G): jobs.put(c)
open(T+"/wrap.sh","w").write("\x23!/bin/bash\nr=$1; shift; a=()\nwhile [ $\x23 -gt 0 ]; do case \"$1\" in -C) case \"$2\" in lto*|linker-plugin-lto|opt-level*|embed-bitcode*|codegen-units*|debuginfo*|strip*|incremental*) shift 2; continue;; esac;; esac; a+=(\"$1\"); shift; done\nexec $r \"${a[@]}\"\n")
os.chmod(T+"/wrap.sh",0o755)
lock=threading.Lock(); n=[0]; stop=[0]; seen=set()
def work(k):
    while not stop[0]:
        try: i,a,l,c,d,s,g=jobs.get_nowait()
        except queue.Empty: return
        e=dict(os.environ,CARGO_TARGET_DIR=f"{T}/g2t{k}",RUSTC_WRAPPER=T+"/wrap.sh",CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=a,CARGO_PROFILE_RELEASE_LTO=l,CARGO_BUILD_JOBS="2")
        if c: e["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"]=c
        if d: e["CARGO_PROFILE_RELEASE_DEBUG"]=d
        if s: e["CARGO_PROFILE_RELEASE_STRIP"]=s
        if i: e["CARGO_PROFILE_RELEASE_INCREMENTAL"]=i
        r=subprocess.run(["cargo","+1.95.0","build","--release","--offline"]+(["--target",g] if g else []),cwd=T+"/l2",env=e,capture_output=True,text=True)
        b=f"{T}/g2t{k}/"+(g+"/" if g else "")+"release/l2"
        o=subprocess.run([b],capture_output=True,text=True).stdout
        with lock:
            n[0]+=1
            ids={x.split()[1] for x in o.splitlines()}
            if r.returncode or not ids: print("FAIL",r.stderr[-300:],flush=True)
            seen.update(ids)
            if ids&want: print("HIT",(i,a,l,c,d,s,g),o,flush=True); 
            if n[0]%100==0: print(n[0],len(seen),flush=True)
ts=[threading.Thread(target=work,args=(k,)) for k in range(5)]
[t.start() for t in ts];[t.join() for t in ts]
print("done",n[0],len(seen))
