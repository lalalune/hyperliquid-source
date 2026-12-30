"""Build REVM KECCAK256 against two pinned keccak-asm and sha3-asm pairs offline."""
from pathlib import Path
from hashlib import sha256
import argparse
import io
import json
import os
import subprocess
import tarfile
import tempfile
import tomllib

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
FILES = {
    "capture.py":"79a834ea77d09b1f1fce5023b482c0ddef8df9eaf6dcb2dd8facfc7a05a8442c",
    "driver.rs":"b0e92e67936a0656f04972aa015ec9889111bb32cef266e2f6e6d67b108ed079",
    "probe.lock":"00abdeb464a875585dd7a037c0d299dc80e20b512e9f3f4a33910da9aacc590b",
    "control.lock":"7f6874e2441fcb78f726b09661e9971fc064e3d08b0ced457e5f3a3f63bd98f8",
    "probe.toml":"67fc50ca21b17be85c32468f6da1662ab67e94d75b677f639a42f5ac5a67283c",
    "table.rs":"500b4f0fa0362f4b123208bc88528357d8fe74ed104aa6bc039bca568efd276a",
}
ARCHIVES = {
    "keccak-asm-0.1.5.crate":"b646a74e746cd25045aa0fd42f4f7f78aa6d119380182c7e63a5593c4ab8df6f",
    "keccak-asm-0.1.6.crate":"fa468878266ad91431012b3e5ef1bf9b170eab22883503a318d46857afa4579a",
    "keccak-asm-0.1.7.crate":"1766b89733097006f3a1388a02849865d6bc98c89273cb622e29fdd209922183",
    "keccak-asm-0.1.8.crate":"dd5dc2c0d691cbf7595cde551ced329cca99c2387c2cbc97754c5d0cd045d3ee",
    "keccak-asm-0.1.9.crate":"f32890f646914a263e39064295005972f0e95b928254061b2aca98445f304ee9",
    "ruint-1.20.1.crate":"2973657b5127d510e230f5c63d2d106af9c8f79393d8b9f4647323e8196bdde5",
    "sha3-asm-0.1.8.crate":"a6287fd675f713484342a89cbf0a386abef5f15919cfad607e5e1f19e1e15331",
    "sha3-asm-0.1.9.crate":"471668161349031e3d415412f996b030c477488eec267cc3cadae3d06c0a367f",
}
CASES = {"boxed":(1,None), "borrowed":(16,"borrowed"), "pinned":(16,"pinned")}
VERSIONS = {"0.1.8":"probe.lock", "0.1.9":"control.lock"}
PARTS = ("state.rs","macros.rs","lib.rs")


def digest(data):
    return sha256(data).hexdigest()


def pinned(path,h):
    data = path.read_bytes()
    assert digest(data) == h,path
    return data


def extract(archives,name,root):
    filename = name+".crate"
    with tarfile.open(fileobj=io.BytesIO(pinned(archives/filename,ARCHIVES[filename])),mode="r:gz") as ar:
        ar.extractall(root,filter="data")
    info = tomllib.loads((root/name/"Cargo.toml").read_text(encoding="utf-8"))["package"]
    assert info["name"]+"-"+info["version"] == name


def compile_pair(archives,out,version,lock):
    cases = {}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        for name in (f"keccak-asm-{version}",f"sha3-asm-{version}","ruint-1.20.1"):
            extract(archives,name,work)
        for name in ("driver.rs","capture.py","table.rs"):
            (work/name).write_bytes(pinned(HERE/name,FILES[name]))
        (work/"capture.py").chmod(0o700)
        manifest = pinned(HERE/"probe.toml",FILES["probe.toml"]).replace(b"0.1.8",version.encode())
        (work/"Cargo.toml").write_bytes(manifest)
        (work/"Cargo.lock").write_bytes(pinned(HERE/lock,FILES[lock]))
        dest = work/"target"
        remap = f"--remap-path-prefix={work}=probe"
        env = dict(os.environ,CARGO_TARGET_DIR=str(dest),RUSTFLAGS=remap)
        subprocess.run(["cargo","+1.95.0","build","--lib","--release","--locked","--offline","-j2"],
                       cwd=work,env=env,check=True)
        deps = dest/"release/deps"
        ext = []
        libs = {}
        for name in ("revm_interpreter","revm_context"):
            path, = deps.glob(f"lib{name}-*.rlib")
            ext.extend(["--extern",f"{name}={path}"])
            libs[path.name] = digest(path.read_bytes())
        flags = ["rustc","+1.95.0","--edition=2021","-Copt-level=3","-Coverflow-checks=yes",
                 "-L",f"dependency={deps}",remap]
        for name,(units,feature) in CASES.items():
            folder = out/version/name
            folder.mkdir(parents=True)
            cfg = ["--cfg",f'feature="{feature}"'] if feature else []
            subprocess.run([*flags,"--crate-name=table","--crate-type=lib","-Clinker-plugin-lto",
                            f"-Ccodegen-units={units}",*cfg,*ext,"table.rs","-o","libtable.rlib"],
                           cwd=work,check=True)
            subprocess.run([*flags,"--crate-name=run","--crate-type=bin","-Clto=thin","-Ccodegen-units=16",
                            "--extern","table=libtable.rlib",f"-Clinker={work/'capture.py'}","driver.rs","-o","run"],
                           env=dict(env,KECCAK_OBJECTS=str(folder)),cwd=work,check=True)
            objs = sorted(folder.glob("*.o"))
            assert objs
            subprocess.run(["ld","-r",*objs,"-o",folder/"table.merged"],check=True)
            cases[name] = dict(objects={p.name:digest(p.read_bytes()) for p in objs},
                               table_sha256=digest((work/"libtable.rlib").read_bytes()),
                               linked_sha256=digest((work/"run").read_bytes()))
            print(version,name,len(objs),cases[name]["linked_sha256"])
        return dict(cases=cases,libraries=libs,manifest_sha256=digest(manifest))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives",type=Path,required=True)
    parser.add_argument("--target-dir",type=Path,required=True)
    args = parser.parse_args()
    out = args.target_dir.resolve()
    assert subprocess.check_output(["rustc","+1.95.0","-V"],text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    out.mkdir(parents=True)
    sources = {}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        for release in range(5,10):
            version = f"0.1.{release}"
            name = "keccak-asm-"+version
            extract(args.archives,name,work)
            src = work/name/"src"
            positions = [(i,line.index("bsz - num")+1) for i,line in enumerate((src/"state.rs").read_text(encoding="utf-8").splitlines(),1)
                         if "memset" in line and "bsz - num" in line]
            assert positions == [(119 if release==9 else 113,40)]
            sources[version] = dict(hashes={f:digest((src/f).read_bytes()) for f in PARTS},position=positions[0])
    assert len({tuple(r["hashes"].values()) for r in sources.values()}) == 2
    inputs = dict(archives=ARCHIVES,files=FILES,sources=sources,builds={})
    for version,lock in VERSIONS.items():
        inputs["builds"][version] = compile_pair(args.archives,out,version,lock)
    (out/"inputs.json").write_text(json.dumps(inputs,sort_keys=True,indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
