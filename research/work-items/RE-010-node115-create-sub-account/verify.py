#!/usr/bin/env python3
"""Compare the timed create-sub-account handler of node #115 with rebuilt Rust."""
import glob
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "create_base", HERE.parent / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, PLT, GOT, DATA = base.d, base.PLT, base.GOT, base.DATA
SOURCES = ("create.rs",)
HARNESS = HERE / "harness"

HASH, MALLOC, MEMCPY = ("4hash", PLT, 0x4ef4560), ("malloc", GOT, (0x64df480, 0x6355830)), ("memcpy", GOT, (0x64df508, "memcpy"))
FREE = ("sdallocx", GOT, (0x64df4a0, 0x635de30))
TIMED = [("new_user", GOT, (0x64e6a40, 0x366aca0)), ("rows_of", PLT, 0x4716880), ("volume", PLT, 0x5ab7f60),
         MALLOC, MEMCPY, HASH, ("4find", PLT, 0x4eff000), ("create", GOT, (0x64e6a48, 0x366a620)),
         ("fee_state", GOT, (0x64e6a50, 0x3c18260)), ("fee_state", GOT, (0x64e6a50, 0x3c18260)),
         HASH, ("4find", PLT, 0x4eff140), ("or_default", PLT, 0x582bfc0),
         HASH, ("4find", PLT, 0x4eff000), ("or_default", PLT, 0x582c250),
         ("5entry", PLT, 0x4ef4a80), ("or_default", PLT, 0x582c1a0), ("event_hash", PLT, 0x421dc00),
         FREE, ("handle_error", GOT, (0x64df498, 0x141e264)), FREE, ("_Unwind_Resume", PLT, "_Unwind_Resume")]

# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {0x5342e30: ("create_sub_account", "5probe18create_sub_account", TIMED)}
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {}


def compile_sources():
    """Build the locked dependencies, then each router copy of the handler on its own."""
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline"],
                       cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        externs = []
        for name in ("tikv_jemallocator", "indexmap", "chrono"):
            lib, = glob.glob(str(deps / f"lib{name}-*.rlib"))
            externs += ["--extern", f"{name}={lib}"]
        for source, copy in ((s, c) for s in SOURCES for c in sorted(set(map(base.copy_of, TARGETS)))):
            out = tmp / copy / source.removesuffix(".rs")
            out.mkdir(parents=True)
            (out / source).write_bytes((HERE / source).read_bytes())
            subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "--cfg", copy, "-Awarnings", "-L", f"dependency={deps}",
                            *externs, source], cwd=out, check=True)
            for path in sorted(out.glob("probe.*.rcgu.o")):
                if path.read_bytes()[:4] == b"\x7fELF":
                    rows += [dict(r, copy=copy) for r in base.functions(d.Object(path.read_bytes()), source)]
    return rows


base.compile_sources = compile_sources

if __name__ == "__main__":
    base.main()
