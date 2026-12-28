"""Compile the final ABCI layout variants. Inspect the resulting ELF objects only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import digest
import state
import workers
from ledger import HERE, ITEMS, ROOT, LINKED_DIGEST, TAIL_INPUTS, require, tail_source, uc
from orders import recover_object

RUST = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings"]


def neighbors(src, count=1):
    src = src.replace("../../../src/", str(ROOT / "src") + "/").replace("../RE-", str(ITEMS) + "/RE-")
    require("fn main() {" in src, "probe entry")
    for i in range(1, count + 1):
        src = src.replace("fn main() {", f"fn main() {{\n    std::hint::black_box(height_{i} as fn(u64) -> u64);")
        src += f"\n#[inline(never)]\nfn height_{i}(n: u64) -> u64 {{ n.saturating_add({i}) }}\n"
    return src


def exported(src):
    return src + "\n#[unsafe(no_mangle)]\npub fn aaa_0(n:u64) -> u64 {n.saturating_add(1)}\n"


def load_builder(folder):
    spec = importlib.util.spec_from_file_location("probe", folder / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def history(folder, out):
    src = out / "base/src"
    src.mkdir(parents=True)
    shutil.copy(ITEMS / "RE-009-node115-abci-round-outcome-map/probe/alloc.rs", src)
    shutil.copytree(ITEMS / "RE-001-node115-foundation-l1map-insert-calls/src/l1_map", src / "l1_map")
    entry = src / "l1_map/entry.rs"
    marker = "impl<'a, K: Ord, V> VacantEntry"
    require(entry.read_text(encoding="utf-8").count(marker) == 1, "vacant implementation")
    entry.write_text(entry.read_text(encoding="utf-8").split(marker)[0] + (folder / "vacant.rs").read_text(encoding="utf-8"), encoding="utf-8")
    with (src / "l1_map/mod.rs").open("a") as module:
        module.write("\n#[inline(never)]\npub fn height_0(n: u64) -> u64 { n.saturating_add(1) }\n")
    main = (folder / "main.rs").read_text(encoding="utf-8")
    (src / "main.rs").write_text(main.replace("fn main() {", "fn main() {\n    black_box(l1_map::height_0 as fn(u64) -> u64);"), encoding="utf-8")
    subprocess.run([*RUST, "-Ccodegen-units=256", "-Clto=thin", f"--remap-path-prefix={src.parent}=base",
                    "--emit=obj", "--out-dir", out, src / "main.rs"], check=True)


def fields(folder, out):
    source = (ITEMS / "RE-002-node115-elf-root-groups/groups.rs").read_text(encoding="utf-8")
    groups = source[:source.index("#[inline(never)]")] + (folder / "group.rs").read_text(encoding="utf-8")
    (out / "groups.rs").write_text(groups + source[source.index("#[cfg(not(test))]\nfn main()"):], encoding="utf-8")
    (out / "fixed.rs").write_text(exported((folder / "fixed.rs").read_text(encoding="utf-8")), encoding="utf-8")
    subprocess.run([*RUST, "-Ccodegen-units=1", "-Cllvm-args=-inline-threshold=50",
                    "fixed.rs", "--crate-type=lib", "--emit=obj", "-o", "fixed.rcgu.o"], cwd=out, check=True)


def locus(folder, out):
    spec = importlib.util.spec_from_file_location("locus", folder / "replay.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    cmd = ["rustc", "+1.95.0", *m.COMMON, "-L", "dependency=."]
    for crate, file, opts in [
        ("node115_abci_blake3", m.HASH_LIB, []),
        ("root_writers", m.WRITER, ["--extern", "node115_abci_blake3=libnode115_abci_blake3.rlib"]),
        ("root", folder / "root.rs", ["--emit=obj,link", "-Ccodegen-units=1", "--extern", "root_writers=libroot_writers.rlib"]),
    ]:
        subprocess.run([*cmd, "--crate-type=rlib", "-O", "--crate-name", crate, *opts, file], cwd=out, check=True)
    (out / "visitors.rs").write_text(neighbors((folder / "visitors.rs").read_text(encoding="utf-8")), encoding="utf-8")
    subprocess.run([*cmd, "--extern", "root=libroot.rlib", out / "visitors.rs", *m.PROFILE,
                    "--emit=obj", "--out-dir", out], cwd=out, check=True)


def constructor(folder, out):
    flags = [*RUST, "--target=x86_64-unknown-linux-gnu"]
    up = ITEMS / "RE-001-node115-foundation-boxed-state-arc-drop/up.rs"
    subprocess.run([*flags, "--crate-type=rlib", "-Zshare-generics=yes", "-Cembed-bitcode=yes", "--crate-name=up",
                    up, "-o", out / "libup.rlib"], env=dict(os.environ, RUSTC_BOOTSTRAP="up"), check=True)
    (out / "probe.rs").write_text(neighbors((folder / "probe.rs").read_text(encoding="utf-8")), encoding="utf-8")
    subprocess.run([*flags, "--emit=obj", "-Ccodegen-units=4", "-Clto=thin", "--crate-name=probe",
                    "--extern", f"up={out}/libup.rlib", "--out-dir", out, out / "probe.rs"], check=True)


def lists(folder, out):
    subprocess.run([*RUST, "--crate-name", "root", "--out-dir", out, folder / "root.rs"], check=True)
    (out / "lists.rs").write_text(neighbors((folder / "lists.rs").read_text(encoding="utf-8")), encoding="utf-8")
    subprocess.run([*RUST, "-Clto=thin", "--extern", f"root={out}/libroot.rlib", "-Ccodegen-units=16",
                    "--emit=obj", "--out-dir", out, out / "lists.rs"], check=True)


def maintenance(folder, out):
    copy = out / "inputs"
    shutil.copytree(folder / "probe", copy / "probe")
    for rel in ("probe/src/main.rs", "collector.rs"):
        src = (folder / rel).read_text(encoding="utf-8").replace("../../../../../src/", str(ROOT / "src") + "/")
        (copy / rel).write_text(neighbors(src, 3), encoding="utf-8")
    workers.maintain(copy, out)


def edges(folder, out):
    deps = state.dependencies(out)
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib, crate in (("anyhow", "anyhow"), ("tikv_jemallocator", "jem_abi")):
        path, = deps.glob(f"lib{crate}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libedges.rlib"
    subprocess.run([*cmd, "--crate-type=rlib", "--crate-name", "bridge", "-Cembed-bitcode=yes",
                    folder / "boundary.rs", "-o", bridge], check=True)
    (out / "edges.rs").write_text(neighbors((folder / "edges.rs").read_text(encoding="utf-8"), 2), encoding="utf-8")
    subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary", out / "edges.rs",
                    "-Csave-temps", "--out-dir", out, "-Clto=thin", "-Ccodegen-units=3",
                    "-Cllvm-args=-import-instr-limit=110", "-Clinker=true"], check=True)


def remap(folder, out):
    h = out / "h"
    shutil.copytree(folder / "harness", h)
    with (h / "src/other.rs").open("a") as lib:
        lib.write("\n#[inline(never)]\npub fn next_height(n:u64) -> u64 {n.saturating_add(1)}\n")
    src = h / "src/main.rs"
    src.write_text(src.read_text(encoding="utf-8").replace("fn main() {", "fn main() {\n    std::hint::black_box(other::next_height as fn(u64) -> u64);"), encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--target-dir", out / "target", "--", "-Csave-temps", "-Csymbol-mangling-version=v0",
                    "-Clinker=true", "-Ccodegen-units=3"], cwd=h, check=True)


def reducer(folder, out):
    deps = digest.build(ITEMS / LINKED_DIGEST, out)
    jem = ITEMS / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
    flags = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=true", "-Cllvm-args=-threads=2",
             "-Csymbol-mangling-version=v0", "-Csave-temps"]
    subprocess.run([*flags, "--crate-type=rlib", "--crate-name=tikv_jemallocator",
                    "-Cembed-bitcode=yes", "-o", out / "libjem.rlib", jem], check=True)
    blake, = deps.glob("libblake3-*.rlib")
    args = [*flags, "-L", f"dependency={deps}", "-L", f"dependency={out}",
            "--extern", f"blake3={blake}", "--extern", f"tikv_jemallocator={out}/libjem.rlib"]
    src = (folder / "producer.rs").read_text(encoding="utf-8")
    (out / "producer.rs").write_text(src + "\n#[inline(never)]\npub fn aaa_0(n:u64) -> u64 {n.saturating_add(1)}\n", encoding="utf-8")
    main = (folder / "main.rs").read_text(encoding="utf-8")
    (out / "main.rs").write_text(main.replace("fn main() {", "fn main() {\n    std::hint::black_box(producer::aaa_0 as fn(u64) -> u64);"), encoding="utf-8")
    subprocess.run([*args, "--crate-type=rlib", "-Cembed-bitcode=yes", "-Ccodegen-units=2", "producer.rs"], cwd=out, check=True)
    subprocess.run([*args, "-Clinker=true", "-Clto=thin", "-Ccodegen-units=16", "--extern",
                    "producer=libproducer.rlib", "main.rs"], cwd=out, check=True)


def library(folder, out):
    probe = load_builder(folder)
    copy = out / "inputs"
    shutil.copytree(folder, copy)
    probe.HERE = copy
    src = copy / ("tables.rs" if (copy / "tables.rs").exists() else "probe/lib.rs")
    src.write_text(exported(src.read_text(encoding="utf-8")), encoding="utf-8")
    probe.build(out)


CASES = [(history, (0x2DBE650, 0x3CDBA10)), (constructor, (0x2D275D0,)), (fields, (0x37146B0,)),
         (locus, (0x3B82F10,)), (lists, (0x3D68D40,)), (maintenance, (0x3D5DCA0, 0x4D98C40)),
         (library, (0x36C6100,)), (library, (0x41F9720,)), (edges, (0x5942B40,)),
         (remap, (0x2357040,)), (reducer, (0x141A250,))]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for build, starts in CASES:
        folder = ITEMS / TAIL_INPUTS[starts[0]][0]
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            out = Path(tmp)
            build(folder, out)
            for va in starts:
                source, _ = tail_source(target, va)
                row = recover_object(folder, va, target, out, source)
                records.append(row)
                print(hex(va), "reproduced", file=sys.stderr, flush=True)
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "tail.json").read_text(encoding="utf-8"), "ABCI final layout replay")


if __name__ == "__main__":
    main()
