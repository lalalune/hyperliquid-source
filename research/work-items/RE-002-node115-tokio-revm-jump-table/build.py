"""RE-002 #3929. Build REVM jump table Debug probes on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
SOURCES = {
    "revm-bytecode": "e33493cf6d996e9242db4f2002caef48ec9aa8c4f3fff3b18aed10ef3942eec7",
    "revm-primitives": "66f39151a31afe93d97f7ac894dd9dcc989368d5ccba19ce079bfc1d73b77452",
}
LIBS = ("alloy_primitives", "once_cell", "serde", "bitvec", "tikv_jemallocator")


def build(args):
    out = args.target_dir
    out.mkdir(parents=True)
    libs = {k: getattr(args, k).resolve() for k in LIBS}
    deps, = {p.parent for p in libs.values()}
    assert all(p.name.startswith(f"lib{k}-") for k, p in libs.items())
    probe = HERE/"probe.rs"
    vt.get(probe, "27b03848b7d1f0983d00a1f725e728cc7f6b3abe7bbfc3a6c18268a311cdac1a")
    capture = vt.get(HERE/"capture.py", "886e16c7fae46289e762bfc41f7939ed18408420b816a205a76855132bd5bec3")
    assert subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    with tempfile.TemporaryDirectory(dir=out) as temp:
        root = Path(temp)
        for name, check in SOURCES.items():
            package = args.cache/f"{name}-41.0.0.crate"
            with tarfile.open(fileobj=io.BytesIO(vt.get(package, check)), mode="r:gz") as arc:
                arc.extractall(root, filter="data")
        linker = root/"capture.py"
        linker.write_bytes(capture)
        linker.chmod(0o700)
        flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                 "-L", f"dependency={deps}", "-L", f"dependency={deps.parents[2]/'release/deps'}",
                 "-L", f"dependency={root}", "--out-dir", str(root)]
        lib = [*flags, f"--remap-path-prefix={root}=crates", "--cfg", 'feature="std"', "--cfg", 'feature="serde"', "-Clinker-plugin-lto",
               "--crate-type", "lib", "--extern", f"serde={libs['serde']}"]
        subprocess.run([*lib, "--crate-name", "revm_primitives", "--extern", f"once_cell={libs['once_cell']}",
                        "--extern", f"alloy_primitives={libs['alloy_primitives']}",
                        root/"revm-primitives-41.0.0/src/lib.rs"], check=True)
        for units in (1, 4, 2):
            subprocess.run([*lib, f"-Ccodegen-units={units}", "--crate-name", "revm_bytecode",
                            "--extern", f"primitives={root/'librevm_primitives.rlib'}",
                            "--extern", f"bitvec={libs['bitvec']}", root/"revm-bytecode-41.0.0/src/lib.rs"], check=True)
            subprocess.run([*flags, "--crate-name", "legacy", "-Clto=thin", f"-Clinker={linker}",
                            "--extern", f"revm_bytecode={root/'librevm_bytecode.rlib'}",
                            "--extern", f"tikv_jemallocator={libs['tikv_jemallocator']}", probe],
                           env=dict(os.environ, ANALYSIS_OBJECT=str(out/f"cgu{units}.o")), check=True)
        shutil.move(root/"legacy", out/"legacy")


def provenance(args):
    info = {}
    for key in LIBS:
        lib = getattr(args, key)
        info[key] = dict(name=lib.name, sha256=vt.digest(lib.read_bytes()))
    (args.target_dir/"inputs.json").write_text(json.dumps(info, indent=2, sort_keys=True)+"\n", encoding="utf-8")


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    for key in LIBS:
        parser.add_argument("--"+key.replace("_", "-"), required=True, type=Path)
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    build(args)
    provenance(args)
    return args


def module(name, path, digest):
    assert sha256(path.read_bytes()).hexdigest() == digest, path
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


vt = module("vtables", ITEMS/"RE-002-node115-tokio-error-vtables/compare.py",
            "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")


if __name__ == "__main__":
    arguments()
