"""Build Alloy EIP transaction hashers against two pinned keccak-asm and sha3-asm pairs offline."""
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
    "capture.py":"2749a3b4c931e2c0cdf2053d21fba489c5a9855892708af5cde09ac3e0f56f8d",
    "driver.rs":"8da2d7934453bbe3c0b43a4fc841946209e122edc4c31653f1a45ff030638ba8",
    "primary.lock":"7ad236a8b232437953ba68ead2397a92c12785cc3c726724c7b2cfa7e9232258",
    "control.lock":"a366c94dc603ea32922da12b4273972d5907d7e8eafcb51c36efabcbbce7abaf",
    "probe.toml":"12d3de7c3e629dee306d6489977cd1259f20b2b18fe339dfaef127d829e7a419",
    "hash.rs":"87fd1a07b351ee5ddae9642502e37db57b04d4c35faf8ded6632149c4c230b45",
}
ARCHIVES = {
    "keccak-asm-0.1.8.crate":"dd5dc2c0d691cbf7595cde551ced329cca99c2387c2cbc97754c5d0cd045d3ee",
    "keccak-asm-0.1.9.crate":"f32890f646914a263e39064295005972f0e95b928254061b2aca98445f304ee9",
    "ruint-1.20.1.crate":"2973657b5127d510e230f5c63d2d106af9c8f79393d8b9f4647323e8196bdde5",
    "sha3-asm-0.1.8.crate":"a6287fd675f713484342a89cbf0a386abef5f15919cfad607e5e1f19e1e15331",
    "sha3-asm-0.1.9.crate":"471668161349031e3d415412f996b030c477488eec267cc3cadae3d06c0a367f",
}
CASES = {"multi":16,"single":1}
VERSIONS = {"0.1.8":"primary.lock", "0.1.9":"control.lock"}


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
        for name in (f"keccak-asm-{version}",f"sha3-asm-{version}","ruint-1.20.1"):
            extract(archives,name,work)
        (work/"jem_abi.rs").write_bytes(pinned(jem,JEM_SHA))
        for name in ("driver.rs","capture.py","hash.rs"):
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
        for name in ("alloy_consensus","alloy_primitives","alloy_rlp"):
            path, = deps.glob(f"lib{name}-*.rlib")
            ext.extend(["--extern",f"{name}={path}"])
            libs[path.name] = digest(path.read_bytes())
        flags = ["rustc","+1.95.0","--edition=2021","-Copt-level=3","-Coverflow-checks=yes",
                 "-L",f"dependency={deps}",remap]
        subprocess.run([*flags,"--crate-name=jem_abi","--crate-type=lib","-Clinker-plugin-lto",
                        "jem_abi.rs","-o","libjem_abi.rlib"],cwd=work,check=True)
        libs["libjem_abi.rlib"] = digest((work/"libjem_abi.rlib").read_bytes())
        for name,units in CASES.items():
            folder = out/version/name
            folder.mkdir(parents=True)
            subprocess.run([*flags,"--crate-name=hash","--crate-type=lib","-Clinker-plugin-lto",
                            f"-Ccodegen-units={units}",*ext,"hash.rs","-o","libhash.rlib"],
                           cwd=work,check=True)
            subprocess.run([*flags,"--crate-name=run","--crate-type=bin","-Clto=thin","-Ccodegen-units=16",
                            "--extern","hash=libhash.rlib","--extern","jem_abi=libjem_abi.rlib",
                            f"-Clinker={work/'capture.py'}","driver.rs","-o","run"],
                           env=dict(env,HASH_OBJECTS=str(folder)),cwd=work,check=True)
            objs = sorted(folder.glob("*.o"))
            assert objs
            subprocess.run(["ld","-r",*objs,"-o",folder/"alloy.merged"],check=True)
            cases[name] = dict(objects={p.name:digest(p.read_bytes()) for p in objs},
                               hash_sha256=digest((work/"libhash.rlib").read_bytes()),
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
