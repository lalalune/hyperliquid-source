"""Build Alloy EIP transaction hashers with and without a larger ThinLTO import limit."""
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
JEM = Path("research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs")
JEM_SHA = "bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789"
FILES = {
    "capture.py":"8e455546fb666041d6d331b72ae1e21e58cff5841022e6fedfa9fc30a1131ac1",
    "driver.rs":"c5d56a24b75a7decf7443df429fe0bd9dde92c6db2b9c2ff5555409822f5505e",
    "primary.lock":"b8769a297f40ccd92095f2ee7244079f0292f0d55266fa12b308852fce378853",
    "alternate.lock":"eccd1b726a844775ea2493430602b68227f9fafa311a1d2dcac1b863f7343a25",
    "control.lock":"7ad236a8b232437953ba68ead2397a92c12785cc3c726724c7b2cfa7e9232258",
    "probe.toml":"340f41554ff4dd64cb5bf467044fece4d3596990595a449c2f843bb868520594",
    "hash.rs":"daaec7e2b44036daabae4d9080cc032429204a49afd7022fe4856fb5bcd79f16",
    "blank.rs":"fce86057f61f1b4150d10dcb1c850a4f110c02a7adf5b88a845a0d323a2b24d3",
}
ARCHIVES = {
    "keccak-asm-0.1.8.crate":"dd5dc2c0d691cbf7595cde551ced329cca99c2387c2cbc97754c5d0cd045d3ee",
    "ruint-1.20.1.crate":"2973657b5127d510e230f5c63d2d106af9c8f79393d8b9f4647323e8196bdde5",
    "sha3-asm-0.1.8.crate":"a6287fd675f713484342a89cbf0a386abef5f15919cfad607e5e1f19e1e15331",
}
CASES = {"limit200":["-Cllvm-args=-import-instr-limit=200"],"default":[]}
VERSIONS = {"1.11.1":"primary.lock", "1.12.1":"alternate.lock", "1.12.2":"control.lock"}
CONSUMERS = ("left","middle","right","first","second","solo")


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


def compile_pair(archives,out,version,lock,jem):
    cases = {}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        for name in ("keccak-asm-0.1.8","sha3-asm-0.1.8","ruint-1.20.1"):
            extract(archives,name,work)
        (work/"jem_abi.rs").write_bytes(pinned(jem,JEM_SHA))
        for name in ("driver.rs","capture.py","hash.rs","blank.rs"):
            (work/name).write_bytes(pinned(HERE/name,FILES[name]))
        (work/"capture.py").chmod(0o700)
        manifest = pinned(HERE/"probe.toml",FILES["probe.toml"])
        (work/"Cargo.toml").write_bytes(manifest)
        lockfile = pinned(HERE/lock,FILES[lock])
        packages = tomllib.loads(lockfile.decode())["package"]
        assert [p["version"] for p in packages if p["name"]=="bytes"] == [version]
        (work/"Cargo.lock").write_bytes(lockfile)
        dest = work/"target"
        remap = f"--remap-path-prefix={work}=probe"
        env = dict(os.environ,CARGO_TARGET_DIR=str(dest),RUSTFLAGS=remap)
        subprocess.run(["cargo","+1.95.0","build","--lib","--release","--locked","--offline","-j2"],
                       cwd=work,env=env,check=True)
        deps = dest/"release/deps"
        ext = []
        libs = {}
        for name in ("alloy_consensus","alloy_primitives","alloy_rlp"):
            path, = deps.glob(f"lib{name}-*.rlib")
            ext.extend(["--extern",f"{name}={path}"])
            libs[path.name] = digest(path.read_bytes())
        flags = ["rustc","+1.95.0","--edition=2021","-Copt-level=3","-Coverflow-checks=yes",
                 "-L",f"dependency={deps}",remap]
        subprocess.run([*flags,"--crate-name=jem_abi","--crate-type=lib","-Clinker-plugin-lto",
                        "jem_abi.rs","-o","libjem_abi.rlib"],cwd=work,check=True)
        libs["libjem_abi.rlib"] = digest((work/"libjem_abi.rlib").read_bytes())
        for name,extra in CASES.items():
            folder = out/version/name
            folder.mkdir(parents=True)
            links,artifacts = [],{}
            for pkg in CONSUMERS:
                lib = f"lib{pkg}.rlib"
                subprocess.run([*flags,f"--crate-name={pkg}","--crate-type=lib","-Clinker-plugin-lto",
                                "-Ccodegen-units=16",*extra,"--cfg",pkg,*ext,"hash.rs","-o",lib],
                               cwd=work,check=True)
                links.extend(["--extern",f"{pkg}={lib}"])
                artifacts[lib] = digest((work/lib).read_bytes())
            subprocess.run([*flags,"--crate-name=run","--crate-type=bin","-Clto=thin","-Ccodegen-units=16",
                            *extra,*links,"--extern","jem_abi=libjem_abi.rlib",
                            f"-Clinker={work/'capture.py'}","driver.rs","-o","run"],
                           env=dict(env,HASH_OBJECTS=str(folder)),cwd=work,check=True)
            objs = sorted(folder.glob("*.o"))
            assert objs
            subprocess.run(["ld","-r",*objs,"-o",folder/"alloy.merged"],check=True)
            cases[name] = dict(objects={p.name:digest(p.read_bytes()) for p in objs},
                               consumers=artifacts,
                               linked_sha256=digest((work/"run").read_bytes()))
            print(version,name,len(objs),cases[name]["linked_sha256"])
        return dict(cases=cases,libraries=libs,manifest_sha256=digest(manifest))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives",type=Path,required=True)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--jem",type=Path,default=JEM)
    args = parser.parse_args()
    out = args.target_dir.resolve()
    assert subprocess.check_output(["rustc","+1.95.0","-V"],text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    out.mkdir(parents=True)
    inputs = dict(archives=ARCHIVES,files=FILES,allocator_sha256=JEM_SHA,builds={})
    for version,lock in VERSIONS.items():
        inputs["builds"][version] = compile_pair(args.archives,out,version,lock,args.jem)
    (out/"inputs.json").write_text(json.dumps(inputs,sort_keys=True,indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
