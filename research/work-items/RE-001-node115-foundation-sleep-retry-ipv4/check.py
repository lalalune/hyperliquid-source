"""Rebuild sleep_retry for an Ipv4Addr attempt and compare it with node 115.

Usage: check.py --out DIR [--write]

probe/ builds the pinned dependencies (anyhow, chrono, tikv-jemallocator); build.sh then compiles lib.rs
and driver.rs with rustc 1.95.0 as in RE-001-node115-foundation-sleep-retry, with three driver units.
The binding rules and the census are those of RE-009-node115-abci-config-readers/harness.py."""
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

RETRY = "5retry11sleep_retry17h"
EXPECTED = dict([
    (0x26A1F70, (RETRY, "sleep_retry with an Ipv4Addr attempt")),
])


def bind(node, start, native, fn):
    """harness.bind, plus one case: a field that points at the end of a literal (the end of the default
    delay slice) must have the whole literal just before its node address (row key literal_end)."""
    rows = []
    for field in fn.fields:
        o, kind = field["offset"], field["kind"]
        gap = harness.end_gap(fn.body, o)
        disp, = struct.unpack_from("<i", native, o)
        va = start + o + gap + disp
        row = dict(offset=o, kind=kind, symbol=field["symbol"] or fn.obj.secs[field["section"]]["name"])
        if kind in harness.GOT:
            if va not in node.pointers:
                return None
            row["slot"] = hex(va)
            va = node.pointers[va]
        row["node"] = va if isinstance(va, str) else hex(va)
        home, sec, value, size = fn.obj.definitions.get(
            field["symbol"], (fn.obj, field["section"], field["value"], None))
        if 0 < sec < len(home.secs) and kind == 2:
            name = home.secs[sec]["name"]
            at = value + field["addend"] + gap
            if name.startswith(".rodata") and not home.tables.get(sec):
                if size is None:
                    width = harness.re.search(r"cst([0-9]+)", name)
                    harness.require(width or name.startswith(".rodata..L"), "literal without extent " + name)
                    size = int(width[1]) if width else len(home.read(sec)) - at
                    value = at
                want = home.read(sec)[at:value + size]
                if not want and at == value + size and size:
                    whole = home.read(sec)[value:value + size]
                    row["literal_end"] = whole.hex()
                    if node.read(va - size, size) != whole:
                        return None
                    rows.append(row)
                    continue
                harness.require(want, "empty literal")
                row["literal"] = want.hex()
                if node.read(va, len(want)) != want:
                    return None
            elif name.startswith(".rodata"):
                targets, position = [], at
                entries = {r["offset"]: r for r in harness.fields_of(fn.obj, sec)}
                while position in entries and entries[position]["section"] == fn.index:
                    e = entries[position]
                    targets.append(e["value"] + e["addend"] - (position - at))
                    position += 4
                harness.require(targets, "unrecognised table " + name)
                found = [va + struct.unpack("<i", node.read(va + 4 * i, 4))[0] - start for i in range(len(targets))]
                row["jump_table"] = targets
                if found != targets:
                    return None
        rows.append(row)
    return rows


def build(out, probe):
    out = Path(out).resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "deps"))
    for command in (["fetch", "--locked"], ["build", "--release", "--locked", "--offline"]):
        subprocess.run(["cargo", "+1.95.0", *command, "--manifest-path", str(probe / "Cargo.toml")],
                       cwd=harness.ROOT, env=env, check=True)
    driver = out / "driver"
    for stale in sorted(driver.glob("driver*")):
        stale.unlink()
    subprocess.run(["bash", str(HERE / "build.sh"), str(driver), str(out / "deps/release/deps")],
                   cwd=harness.ROOT, check=True)
    return sorted(p for p in sorted(driver.glob("driver.driver.*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF")


if __name__ == "__main__":
    harness.build = build
    harness.bind = bind
    harness.main(HERE, EXPECTED)
