"""Compile public REVM EXP with and without an independent reference to U256::pow."""
from hashlib import sha256
from pathlib import Path
import argparse
import importlib.util
import json
import os
import subprocess
import tempfile

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
HOST = ITEMS/"RE-002-node115-tokio-revm-host-dispatch"
LIB = ITEMS/"RE-002-node115-tokio-revm-storage-copy"
reader = HOST/"build.py"
assert sha256(reader.read_bytes()).hexdigest() == "99f5d506278dcd9cb3d7d8f77b2562b0d3bc544a6e814ad2b3702295562dc800"
spec = importlib.util.spec_from_file_location("host", reader)
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
CASES = {"owned":("owned",True), "borrowed":("borrowed",True), "stock":("stock",True), "inline":("owned",False)}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps",type=Path,required=True)
    parser.add_argument("--target-dir",type=Path,required=True)
    args = parser.parse_args()
    assert subprocess.check_output(host.RUST[:2]+["-V"],text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    probe = host.pinned(HOST/"probe.rs","99f18b0180db07e37ee230f25c0e4c15f4e7148997a70f7cad37e52258741ee1")
    power = host.pinned(HERE/"power.rs","b544b237dbcee88cfd450d27c2ed6c9b53ad8d05f114da065286eb5b5037b714")
    driver = host.pinned(HERE/"driver.rs","aedb07e269ca823374b4ddd73f7938776da94ecd1a73d8520b5395ffb3291a4c")
    capture = host.pinned(LIB/"capture.py","7e015efc3cc38d48c3c960f5f6aca1f35a63e7c274166b7971dd376c6aefe3ee")
    host.pinned(host.HARNESS/"Cargo.lock","f3ae26cd43496290a7963df751206c68a17dcd7e48528bca4a765122ba82a308")
    deps, out = args.deps.resolve(), args.target_dir.resolve()
    libs = host.wave6(deps)
    inputs = {name:dict(file=p.name,sha256=digest(p)) for name,p in libs.items()}
    ext = []
    for name in ("revm_context","revm_database","revm_interpreter"):
        ext.extend(["--extern",f"{name}={libs[name]}"])
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        (work/"driver.rs").write_bytes(driver)
        (work/"capture.py").write_bytes(capture)
        (work/"capture.py").chmod(0o700)
        for key,(local,retain) in CASES.items():
            folder = out/key
            folder.mkdir()
            (work/"probe.rs").write_bytes(probe+(b"\n"+power if retain else b""))
            subprocess.run([*host.RUST,"-Ccodegen-units=1","-L",f"dependency={deps}",
                            "--crate-name=table","-Clinker-plugin-lto",f"--remap-path-prefix={work}=src",
                            "--cfg","empty","--cfg",local,*ext,"probe.rs","-o","libtable.rlib"],
                           cwd=work,check=True)
            flags = ["--cfg","retain_power"] if retain else []
            env = dict(os.environ,REVM_OBJECTS=str(folder))
            subprocess.run(["rustc","+1.95.0","--edition=2021","--crate-type=bin","-Copt-level=3",
                            "-Coverflow-checks=yes","-Ccodegen-units=1","-Clto=thin",
                            "-L",f"dependency={deps}",f"-Clinker={work/'capture.py'}",*flags,
                            "--extern","table=libtable.rlib","driver.rs","-o","run"],cwd=work,env=env,check=True)
            objs = sorted(folder.glob("*.o"))
            assert objs
            subprocess.run(["ld","-r",*objs,"-o",folder/"table.merged"],check=True)
            inputs[key] = dict(variant=CASES[key],table_sha256=digest(work/"libtable.rlib"),
                               objects={p.name:digest(p) for p in objs},linked_sha256=digest(work/"run"))
            print(key,len(objs),"objects",digest(work/"libtable.rlib"))
    (out/"inputs.json").write_text(json.dumps(inputs,sort_keys=True,indent=2)+"\n")


if __name__ == "__main__":
    main()
