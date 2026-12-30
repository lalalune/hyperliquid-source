"""Independent offline ruint consumer probe for Linux x86-64 node #115."""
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
CASES = {"current":("1.20.1",2), "earlier":("1.19.0",2), "single":("1.20.1",1)}
SOURCES = {
    "batch.rs":"e9d49d41dc110c85818a3c84301f712181347e3699ecc0db5ac315dc28a0e900",
    "calc.rs":"4d6399cde5642eb3c03ce5d25e91c7a54bd991cd4fec53988ef6f6449cb3e63b",
    "driver.rs":"17527525118400591c350f6522b964cadb14063b0c884f1897ab02752eea5017",
    "capture.py":"49d32c69961da11a5b647a168abf06cda33b8c19b994a43bd8ab691da0b51041",
}
ARCHIVES = {
    "ruint-1.19.0":"45caf26f647c19115bf9c453c70ffe4a4a3a6390dceebd942610584f99b8ddce",
    "ruint-1.20.1":"2973657b5127d510e230f5c63d2d106af9c8f79393d8b9f4647323e8196bdde5",
    "ruint-macro-1.2.1":"48fd7bd8a6377e15ad9d42a8ec25371b94ddc67abe7c8b9127bec79bebaaae18",
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pinned(path, expected):
    raw = path.read_bytes()
    assert sha256(raw).hexdigest() == expected, path
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    args = parser.parse_args()
    out = args.target_dir.resolve()
    rust = ["rustc","+1.95.0"]
    assert subprocess.check_output([*rust,"-V"],text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    out.mkdir(parents=True)
    inputs = dict(archives=ARCHIVES,sources=SOURCES,cases={})
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        for name,h in SOURCES.items():
            (work/name).write_bytes(pinned(HERE/name,h))
        (work/"capture.py").chmod(0o700)
        for name,h in ARCHIVES.items():
            raw = pinned(args.archives/f"{name}.crate",h)
            with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as archive:
                archive.extractall(work,filter="data")
            info = tomllib.loads((work/name/"Cargo.toml").read_text(encoding="utf-8"))
            package = info["package"]
            assert name == package["name"]+"-"+package["version"] and package["license"] == "MIT"
            if package["name"] == "ruint":
                assert info["dependencies"]["ruint-macro"]["version"] == "1.2.1"
        def compile_rust(*flags,env=None):
            subprocess.run([*rust,"-Copt-level=3","-Coverflow-checks=yes",f"--remap-path-prefix={work}=src",*flags],
                           cwd=work,env=env,check=True)
        compile_rust("--edition=2021","--crate-type=proc-macro","--crate-name=ruint_macro",
                     "--extern","proc_macro","ruint-macro-1.2.1/src/lib.rs","-o","libruint_macro.so")
        inputs["macro_sha256"] = digest(work/"libruint_macro.so")
        for key,(version,units) in CASES.items():
            folder = out/key
            folder.mkdir()
            compile_rust("--edition=2024","--crate-type=lib","--crate-name=ruint","-Clinker-plugin-lto",
                         "--extern","ruint_macro=libruint_macro.so","--cfg",'feature="std"',"--cfg",'feature="alloc"',
                         f"ruint-{version}/src/lib.rs","-o","libruint.rlib")
            for consumer in ("calc","batch"):
                compile_rust("--edition=2021","--crate-type=lib",f"--crate-name={consumer}","-Clinker-plugin-lto",
                             "--extern","ruint=libruint.rlib","-L","dependency=.",f"-Ccodegen-units={units}",
                             f"{consumer}.rs","-o",f"lib{consumer}.rlib")
            compile_rust("--edition=2021","--crate-type=bin","--crate-name=run","-Clto=thin","-Ccodegen-units=16",
                         "--extern","calc=libcalc.rlib","--extern","batch=libbatch.rlib","-L","dependency=.",
                         f"-Clinker={work/'capture.py'}","driver.rs","-o","run",
                         env=dict(os.environ,RUINT_OBJECTS=str(folder)))
            (work/"run").replace(folder/"run")
            objects = {p.name:digest(p) for p in sorted(folder.glob("*.o"))}
            linked = digest(folder/"run")
            libs = {p.name:digest(p) for p in sorted(work.glob("*.rlib"))}
            inputs["cases"][key] = dict(version=version,units=units,libraries=libs,objects=objects,linked_sha256=linked)
            print(version,units,"codegen units",len(objects),"objects",linked)
    (out/"inputs.json").write_text(json.dumps(inputs,sort_keys=True,indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
