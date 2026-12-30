"""Compile the REVM BLOCKHASH caller with a stand-in database provider."""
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
CASES = {"single": 1, "multi": 16}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    args = parser.parse_args()
    assert subprocess.check_output(host.RUST[:2]+["-V"], text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    probe = host.pinned(HERE/"table.rs", "11625355f69e88e707f1f5974021ee5aca6e4ae911f73fc75a4dd024cac4215d")
    provider = host.pinned(HERE/"provider.rs", "876ac71cf424147c18386d2b0271c232c5258cb5851f7599e2dd24a400175b32")
    driver = host.pinned(HERE/"driver.rs", "b0e92e67936a0656f04972aa015ec9889111bb32cef266e2f6e6d67b108ed079")
    capture = host.pinned(HERE/"capture.py", "dc87cca0d314451d63a88a0a6679645b9809bfd53ba0ee92ca89200267ca2b1a")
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
        (work/"table.rs").write_bytes(probe)
        (work/"provider.rs").write_bytes(provider)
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
        subprocess.run([*host.RUST, "-L", f"dependency={deps}", "--crate-name=provider",
                        "-Ccodegen-units=16", "-Clinker-plugin-lto", f"--remap-path-prefix={work}=src",
                        "--extern", f"revm_database_interface={libs['database_interface']}",
                        "provider.rs", "-o", "libprovider.rlib"], cwd=work,check=True)
        inputs["provider_sha256"] = digest(work/"libprovider.rlib")
        for key, units in CASES.items():
            folder = out/key
            folder.mkdir()
            subprocess.run([*host.RUST, f"-Ccodegen-units={units}", "-L", f"dependency={deps}",
                            "--crate-name=table", "-Clinker-plugin-lto", f"--remap-path-prefix={work}=src",
                            "--extern", f"revm_context={ctx}", "--extern", f"revm_interpreter={libs['revm_interpreter']}",
                            "--extern", "provider=libprovider.rlib", "table.rs", "-o", "libtable.rlib"],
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
