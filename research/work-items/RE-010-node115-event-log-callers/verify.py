#!/usr/bin/env python3
"""Compare callers of the event log in node #115 with rebuilt Rust: a ledger transfer and the recording vote handler."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("log_callers_base", ITEMS / "RE-010-node115-vote-event-handlers/verify.py")
last = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(last)
base, d = last.base, last.d
PLT, GOT, DATA = last.PLT, last.GOT, last.DATA
ROOTS = ("transfer.rs", "vote.rs")
SOURCES = (*ROOTS, "events.rs")

VOTE = last.apply(0x5631820)
FLOAT_LOW, FLOAT_HIGH, QUIET, ALLOC_FAILED = VOTE[3], VOTE[4], VOTE[8], VOTE[9]
# The log function of the recording router.
REAL = ("6events6record", GOT, (0x64ebc18, 0x51fb310))


def transfer(inner, log):
    return [("7callees8transfer", PLT, inner), last.MALLOC, ("7callees6digest", PLT, 0x421dc00), FLOAT_LOW, FLOAT_HIGH,
            last.MILLION, log, ALLOC_FAILED, last.FREE, base.RESUME]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2c037a0: ("transfer", "5probe5inner", transfer(0x2a82ea0, QUIET)),
    0x54f3980: ("transfer", "5probe5inner", transfer(0x54df920, QUIET)),
    0x54f3b50: ("transfer", "5probe5inner", transfer(0x54e03e0, REAL)),
    # Unlike the other copies this one does not copy the event before the call.
    0x54f2840: ("vote", "5probe5apply", [REAL if o == QUIET else o for o in VOTE if o != last.MEMCPY]),
}
COPIES = {0x54f3b50: "recording", 0x54f2840: "recording"}


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe"],
                       cwd=base.HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        lib, = deps.glob("libtikv_jemallocator-*.rlib")
        for root in ROOTS:
            for copy in sorted(set(map(base.copy_of, TARGETS))):
                out = tmp / copy / root.removesuffix(".rs")
                out.mkdir(parents=True)
                for name in (root, "events.rs"):
                    (out / name).write_bytes((HERE / name).read_bytes())
                subprocess.run(["rustc", "+1.95.0", "--crate-type", "rlib", "--edition", "2021", "--crate-name", "events",
                                "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Awarnings",
                                "--cfg", copy, "events.rs"], cwd=out, check=True)
                subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "--cfg", copy, "-Awarnings", "-L",
                                f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}", "--extern",
                                "events=libevents.rlib", root], cwd=out, check=True)
                for path in sorted(out.glob("*.rcgu.o")):
                    blob = path.read_bytes()
                    if blob[:4] == b"\x7fELF":
                        rows += [dict(row, source=root, copy=copy) for row in last.functions(last.Object(blob))]
    return rows


# The shared check() and main() use these. `place` is the one of the vote packet.
last.TARGETS = TARGETS
base.HERE, base.SOURCES, base.TARGETS, base.COPIES = HERE, SOURCES, TARGETS, COPIES
base.compile_sources = compile_sources
check = base.check

if __name__ == "__main__":
    base.main()
