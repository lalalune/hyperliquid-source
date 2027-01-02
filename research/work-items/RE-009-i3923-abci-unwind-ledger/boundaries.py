"""Offline builds of the root and execution probes. No target or probe is executed."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from ledger import HERE, ROOT, ITEMS, uc, require
from waves import configure

HISTORY = ITEMS / "RE-009-node115-abci-end-block-history"
EDGES = ITEMS / "RE-009-node115-abci-execution-edges"
BATCH = ITEMS / "RE-009-node115-abci-hash-batch-identity"


def build(work):
    home = work / "cargo"
    configure(home)
    probe = work / "hash"
    shutil.copytree(BATCH / "hash", probe)
    for manifest in (probe / "Cargo.toml", probe / "observe/Cargo.toml"):
        text = manifest.read_text()
        relative = "../../../../" if manifest.parent == probe else "../../../../../"
        manifest.write_text(text.replace(relative + "src/node115-abci", str(ROOT / "src/node115-abci")))
    manifest = probe / "Cargo.toml"
    with manifest.open("a") as stream:
        stream.write('\n[dependencies.anyhow]\nversion="=1.0.86"\n')
    env = dict(os.environ, CARGO_HOME=str(home), RUSTFLAGS="-C save-temps", CARGO_BUILD_JOBS="3")
    cargo = ["cargo", "+1.95.0"]
    subprocess.run([*cargo, "generate-lockfile", "--offline", "--manifest-path", manifest], check=True, env=env)
    subprocess.run([*cargo, "rustc", "--offline", "--locked", "--release", "--manifest-path", manifest,
                    "--target-dir", work / "target"], check=True, env=env)
    deps = work / "target/release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("anyhow", "tikv_jemallocator"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = work / "libedges.rlib"
    subprocess.run([*cmd, "--crate-type=rlib", "--crate-name", "bridge", "-Cembed-bitcode=yes",
                    EDGES / "boundary.rs", "-o", bridge], check=True)
    subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary",
                    EDGES / "edges.rs", "-Csave-temps", "--out-dir", work, "-Clto=thin",
                    "-Ccodegen-units=3", "-Cllvm-args=-import-instr-limit=110", "-Clinker=true"], check=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-name", "depth",
                    "--crate-type=lib", "-O", "-Ccodegen-units=1", "--emit=obj",
                    "-Ztls-model=initial-exec", EDGES / "depth.rs", "-o", work / "depth.o"],
                   check=True, env=dict(os.environ, RUSTC_BOOTSTRAP="depth"))
    return deps


STARTS = {
    HISTORY: {0x5A03FA0, 0x5A046F0},
    BATCH: {0x2BB37C0, 0x548D8C0, 0x548DAD0},
    EDGES: {0x150D9B0, 0x2A8DF90, 0x2C7CBA0, 0x5942B40},
}


def collect(target, folder, objects):
    doc = json.loads((folder / "compiled.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "source target")
    selected = [r for r in doc["records"] if r["start"] in STARTS[folder]]
    found = {}
    for path in objects:
        obj = uc.Object(path.read_bytes())
        for syms, section, offset, size in obj.functions():
            for row in selected:
                va = row["start"]
                if size != row["end"] - va:
                    continue
                body, fields = obj.body(section, offset, size)
                if hashlib.sha256(body).hexdigest() != row["source_body_sha256"]:
                    continue
                # The two history functions share the same object bytes.
                if folder == HISTORY and row["symbol"] not in syms:
                    continue
                native = target.body(va, size)
                require(target.fdes[va]["end"] == row["end"], "target FDE")
                require(hashlib.sha256(native).hexdigest() == row["target_body_sha256"], "target code")
                require(uc.same_code(body, fields, native) and obj.relaxed(section, offset, body, native),
                        "compiled code")
                frame = obj.frame(section, offset)
                record = dict(start=va, end=va + size, packet=folder.name,
                              source_body_sha256=row["source_body_sha256"],
                              target_body_sha256=row["target_body_sha256"],
                              compiled={k: frame[k] for k in ("start", *uc.FIELDS, "sites")})
                require(found.setdefault(va, record) == record, "conflicting compiler frames")
                print(hex(va), uc.cause(frame, target.frame(va)), file=sys.stderr)
    require(set(found) == STARTS[folder], f"missing functions in {folder.name}")
    return list(found.values())


def history(target, work):
    spec = importlib.util.spec_from_file_location("history_probe", HISTORY / "record.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    out = work / "hist"
    probe.build(out, probe.DEVICE)
    return collect(target, HISTORY, sorted(out.glob("*.o")))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        deps = build(work)
        records = collect(target, BATCH, sorted(deps.glob("hash_probe-*.hash_probe*.rcgu.o")))
        records += history(target, work)
        records += collect(target, EDGES, [work / "depth.o", *sorted(work.glob("boundary.boundary.*.rcgu.o"))])
    records.sort(key=lambda r: r["start"])
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "boundaries.json").read_text(), "boundary replay")


if __name__ == "__main__":
    main()
