"""Compile REVM copy, store and storage opcodes through a separate library and driver."""
import argparse
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
HOST = Path("research/work-items/RE-002-node115-tokio-revm-host-dispatch")
helper = HOST/"build.py"
assert sha256(helper.read_bytes()).hexdigest() == "99f5d506278dcd9cb3d7d8f77b2562b0d3bc544a6e814ad2b3702295562dc800"
spec = importlib.util.spec_from_file_location("host", helper)
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
FEATURES = ["optional_balance_check", "optional_block_gas_limit", "optional_no_base_fee"]
CASES = {
    "single": ("empty", "owned", 1),
    "owned": ("empty", "owned", 16),
    "borrowed": ("empty", "borrowed", 16),
    "cache": ("cache", "owned", 16),
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    args = parser.parse_args()
    assert subprocess.check_output(host.RUST[:2]+["-V"], text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    probe = host.pinned(HOST/"probe.rs", "99f18b0180db07e37ee230f25c0e4c15f4e7148997a70f7cad37e52258741ee1")
    driver = host.pinned(HERE/"driver.rs", "b0e92e67936a0656f04972aa015ec9889111bb32cef266e2f6e6d67b108ed079")
    capture = host.pinned(HERE/"capture.py", "7e015efc3cc38d48c3c960f5f6aca1f35a63e7c274166b7971dd376c6aefe3ee")
    host.pinned(host.HARNESS/"Cargo.lock", "f3ae26cd43496290a7963df751206c68a17dcd7e48528bca4a765122ba82a308")
    deps = args.deps.resolve()
    out = args.target_dir.resolve()
    libs = host.wave6(deps)
    out.mkdir(parents=True)
    inputs = {name: dict(file=p.name, sha256=digest(p)) for name,p in libs.items()}
    ext = []
    for name,p in sorted(libs.items()):
        if not name.startswith("revm_"):
            ext += ["--extern", f"{name}={p}"]
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(host.pinned(args.archive, host.SHA)), mode="r:gz") as archive:
            archive.extractall(work, filter="data")
        src = work/"revm-context-41.0.0"
        features = tomllib.loads((src/"Cargo.toml").read_text(encoding="utf-8"))["features"]
        (work/"probe.rs").write_bytes(probe)
        (work/"driver.rs").write_bytes(driver)
        (work/"capture.py").write_bytes(capture)
        (work/"capture.py").chmod(0o700)
        flags = []
        for feature in ["serde", "std", *FEATURES]:
            flags += ["--cfg", f'feature="{feature}"']
        assert all(features[f] == [] for f in FEATURES)
        ctx = work/"librevm_context_check.rlib"
        subprocess.run([*host.RUST, "-L", f"dependency={deps}", "--crate-name=revm_context",
                        "-Clinker-plugin-lto", f"--remap-path-prefix={work}=src", *flags, *ext,
                        src/"src/lib.rs", "-o", ctx], check=True)
        inputs["context"] = dict(features=FEATURES, sha256=digest(ctx))
        for key, (db, local, units) in CASES.items():
            folder = out/key
            folder.mkdir()
            subprocess.run([*host.RUST, f"-Ccodegen-units={units}", "-L", f"dependency={deps}",
                            "--crate-name=table", "-Clinker-plugin-lto", f"--remap-path-prefix={work}=src",
                            "--cfg", db, "--cfg", local,
                            "--extern", f"revm_context={ctx}", "--extern", f"revm_interpreter={libs['revm_interpreter']}",
                            "--extern", f"revm_database={libs['revm_database']}", "probe.rs", "-o", "libtable.rlib"],
                           cwd=work, check=True)
            env = dict(os.environ, REVM_OBJECTS=str(folder))
            subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "-Copt-level=3",
                            "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
                            "-L", f"dependency={deps}", "-L", "dependency=.", f"-Clinker={work/'capture.py'}",
                            "--extern", "table=libtable.rlib", "driver.rs", "-o", "run"],
                           env=env, cwd=work, check=True)
            objs = sorted(folder.glob("*.o"))
            assert objs
            subprocess.run(["ld", "-r", *objs, "-o", folder/"table.merged"], check=True)
            inputs[key] = dict(variant=CASES[key], table_sha256=digest(work/"libtable.rlib"),
                               objects={p.name:digest(p) for p in objs}, linked_sha256=digest(work/"run"))
            print(key, len(objs), "objects", digest(work/"libtable.rlib"))
    (out/"inputs.json").write_text(json.dumps(inputs, sort_keys=True, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
