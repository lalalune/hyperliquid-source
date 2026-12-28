"""Copy the pinned offline dependencies and annotate only local, temporary sources."""
from hashlib import sha256
from pathlib import Path
import os
import re
import shutil
import sys
import tomllib

H = Path("research/work-items/RE-002-node115-rayon-user-rows/harness")
P = Path(__file__).resolve().parent
output = Path(sys.argv[1])
cache = output/"cargo"


def copy(dest, path, src):
    f = dest / path.relative_to(src)
    f.parent.mkdir(exist_ok=True, parents=True)
    shutil.copyfile(path, f)


def stage():
    src=Path(os.environ.get("CARGO_HOME", Path.home()/".cargo"))
    for n in ("Cargo.toml","Cargo.lock","user-state/Cargo.toml","user-state/src/lib.rs"):
        copy(output,H/n,Path("."))
    for path in (src/"registry/index").glob("*/config.json"):
        copy(cache,path,src)
    for row in tomllib.loads((H/"Cargo.lock").read_text(encoding="utf-8"))["package"]:
        if "checksum" not in row:
            continue
        name,version=row["name"],row["version"]
        prefix=name[:2]+"/"+name[2:4] if len(name)>3 else "3/"+name[0] if len(name)==3 else str(len(name))
        for path in (src/"registry/index").glob("*/.cache/"+prefix+"/"+name):
            copy(cache,path,src)
        files=list((src/"registry/cache").glob("*/"+name+"-"+version+".crate"))
        if not files:
            raise ValueError("missing cached archive "+name+" "+version)
        for path in files:
            if sha256(path.read_bytes()).hexdigest()!=row["checksum"]:
                raise ValueError("archive checksum "+name+" "+version)
            copy(cache,path,src)
    for rs in ("main.rs","root.rs"):
        copy(output/H/"src",P/rs,P)
    for rs in ("root_dispatch.rs","snapshot_root.rs"):
        copy(output/H/"src",Path("src/node115-db/src")/rs,Path("src/node115-db/src"))


def edit(path,expr,repl,count):
    new,n=re.subn(expr,repl,path.read_text(encoding="utf-8"),flags=re.MULTILINE)
    if n!=count:
        raise ValueError(f"bad source count {path} {n} (expected {count})")
    path.write_text(new, encoding="utf-8")


def patch():
    base=output/H
    for lib in ("rayon-1.10.0","rayon-core-1.12.1"):
        (d,)=list((cache/"registry/src").glob("*/"+lib))
        shutil.copytree(d,base/"local"/lib)
    with (base/"Cargo.toml").open("a") as f:
        f.write('\n[patch.crates-io]\nrayon = {path="local/rayon-1.10.0"}\n'
                'rayon-core = {path="local/rayon-core-1.12.1"}\n')
    edit(base/"Cargo.lock",r'(name = "rayon(?:-core)?"\nversion = "[^\n]+"\n)source = .*\nchecksum = .*\n',r'\1',2)
    local=base/"local"
    edit(local/"rayon-1.10.0/src/iter/plumbing/mod.rs",
         r'^(    fn consume_iter<I>\(mut self, iter: I\))',r'    #[inline(never)] \1',1)
    edit(local/"rayon-core-1.12.1/src/registry.rs",
         r'^( *pub\(super\) fn in_worker<OP, R>\()',r'#[inline(always)] \1',2)
    edit(local/"rayon-core-1.12.1/src/join/mod.rs",
         r'^(pub fn join_context<)',r'#[inline(always)] \1',1)
    for path in [base/"Cargo.lock",base/"Cargo.toml",local/"rayon-1.10.0/src/iter/plumbing/mod.rs",
                 local/"rayon-core-1.12.1/src/registry.rs",local/"rayon-core-1.12.1/src/join/mod.rs"]:
        print(sha256(path.read_bytes()).hexdigest(),path.relative_to(base))


if sys.argv[2]=="copy":
    stage()
elif sys.argv[2]=="inline":
    patch()
else:
    raise ValueError("profile")
