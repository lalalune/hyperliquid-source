"""Compile independent Alloy transaction encoder witnesses offline with controlled pin changes."""
from hashlib import sha256
from pathlib import Path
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
CASES = {
    "primary": ("1.20.1","0.2.3","7213d85720e8048461d61f8a03dc99301cbb7fe95c88f9c708cfb636241ae87c"),
    "earlier": ("1.20.0","0.2.3","b1afe6c4c6e5fbc9b5591f523997b9fcdc33d0d7afc356332aa4fadcbfb02c16"),
    "later": ("1.21.1","0.2.3","5b71f16a674c4352adc2cf484478e918fc4378d2aeab952a5f852284fe3165fa"),
    "moved": ("1.20.1","0.2.4","f57641e7795c8642746f1a6efec2f5cf9f1d3264187fd2402e2c30ba9df510af"),
}
ARCHIVES = {
    "1.20.0":"f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970",
    "1.20.1":"2973657b5127d510e230f5c63d2d106af9c8f79393d8b9f4647323e8196bdde5",
    "1.21.1":"a0de3fa9b4dac39cc2bd65679bacf9f531899d933605e2963b40c2129cdb55f2",
}


def digest(data):
    return sha256(data).hexdigest()


def pinned(path,h):
    data = path.read_bytes()
    assert digest(data) == h, path
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives",type=Path,required=True)
    parser.add_argument("--target-dir",type=Path,required=True)
    args = parser.parse_args()
    assert subprocess.check_output(["rustc","+1.95.0","-V"],text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    out = args.target_dir.resolve()
    out.mkdir(parents=True)
    manifest = pinned(HERE/"probe.toml","58652f9a33f92a5d151432bc0f6b07ebc132cf23c808b04e9e3a56ba314a623d")
    src = pinned(HERE/"encode.rs","e9cef6158acbf435be059a1d272a78ea04d0f2182fb09e19bce447a326ff8185")
    wrapper = pinned(HERE/"capture.py","727ed00644704e7e887ea97a3f2afba8a0ad926c1aba75361599fd115e812456")
    inputs = {}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        for version,h in ARCHIVES.items():
            name = "ruint-"+version
            data = pinned(args.archives/(name+".crate"),h)
            with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as ar:
                ar.extractall(work,filter="data")
            crate = tomllib.loads((work/name/"Cargo.toml").read_text(encoding="utf-8"))["package"]
            assert (crate["name"],crate["version"]) == ("ruint",version)
        (work/"encode.rs").write_bytes(src)
        capture = work/"capture.py"
        capture.write_bytes(wrapper)
        capture.chmod(0o700)
        env = dict(os.environ,CARGO_TARGET_DIR=str(work/"target"),RUSTFLAGS=f"--remap-path-prefix={work}=probe")
        for tag,(version,eip,lock) in CASES.items():
            dest = out/tag
            dest.mkdir()
            cfg = manifest.replace(b"1.20.1",version.encode()).replace(b"0.2.3",eip.encode())
            (work/"Cargo.toml").write_bytes(cfg)
            (work/"Cargo.lock").write_bytes(pinned(HERE/f"{tag}.lock",lock))
            subprocess.run(["cargo","+1.95.0","rustc","--bin","encode","--offline","--release","--locked",
                            "-j2","--",f"-Clinker={capture}"],cwd=work,env=dict(env,ENCODE_OBJECTS=str(dest)),check=True)
            paths = sorted(dest.glob("*.o"))
            assert paths
            subprocess.run(["ld","-r",*paths,"-o",dest/"alloy.merged"],check=True)
            inputs[tag] = dict(ruint=version,eip2930=eip,lock_sha256=lock,manifest_sha256=digest(cfg),
                               objects={p.name:digest(p.read_bytes()) for p in paths},
                               linked_sha256=digest((work/"target/release/encode").read_bytes()))
            print(tag,version,eip,len(paths),inputs[tag]["linked_sha256"])
    (out/"inputs.json").write_text(json.dumps(inputs,sort_keys=True,indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
