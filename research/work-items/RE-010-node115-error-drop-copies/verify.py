#!/usr/bin/env python3
"""Compare twelve more copies of the error's drop code in node #115 with the RE-005 source model."""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("error_drop_base", ITEMS / "RE-010-node115-vote-event-handlers/verify.py")
last = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(last)
base, d, u, require = last.base, last.d, last.u, last.require
PLT, GOT, DATA, FREE = last.PLT, last.GOT, last.DATA, last.FREE
# The source model of 0x36dae30. `main` hashes these files into the records.
MODEL = "../RE-005-node115-error-drop-glue/candidate/src/"
SOURCES = ("Cargo.toml", "Cargo.lock", MODEL + "lib.rs", MODEL + "tags.rs")
FLAGS = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet", "--", "-Awarnings"]
# Dependencies, all tracked in this repository.
VENDORED = {
    "src/node-runtime/vendor": ("autocfg-1.5.1 byteorder-1.5.0 itoa-1.0.19 memchr-2.8.3 num-traits-0.2.19 "
                                "proc-macro2-1.0.107 quote-1.0.47 rmp-0.8.15 rmp-serde-1.3.0 serde-1.0.229 "
                                "serde_core-1.0.229 serde_derive-1.0.229 serde_json-1.0.154 syn-3.0.10 "
                                "unicode-ident-1.0.27 zmij-1.0.23"),
    "src/node115-risk-spot-keyed-refresh/vendor": (
        "cc-1.14.0 find-msvc-tools-0.1.18 tikv-jemallocator-0.6.0 "
        "tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7"),
    "src/net-utils/vendor": "libc-0.2.191",
    "src/node115-consensus/vendor": "shlex-2.0.1",
    "src/node115-l1-block-number-precompile/vendor": "bytes-1.11.1",
    "research/work-items/RE-015-node115-info-api-identity-batch-10/harness/vendor": "anyhow-1.0.104",
}
CONFIG = '[source.crates-io]\nreplace-with = "repo"\n[source.repo]\ndirectory = "vendor"\n'
CRATE = "node115_error_drop"
PATTERN = rf"drop_in_place\$LT\${CRATE}\.\.Error\$GT\$"

# start: (four jump tables in operand order, drop of std::io::Error, drop of the nested enum)
COPIES_IN_NODE = {
    0x189d310: ((0x4b0208, 0x4b0478, 0x4b0570, 0x4b04e0), 0x189e140, 0x18a6af0),
    0x2436940: ((0x5ecb38, 0x5ecda8, 0x5ecea0, 0x5ece10), 0x2437040, 0x243a000),
    0x2931e00: ((0x5fd5d0, 0x5fd840, 0x5fd938, 0x5fd8a8), 0x2932170, 0x29337f0),
    0x38f6320: ((0x79e394, 0x79e604, 0x79e6fc, 0x79e66c), 0x38f6c90, 0x38fcfe0),
    0x3d08df0: ((0x7b89d8, 0x7b8c48, 0x7b8d40, 0x7b8cb0), 0x3d09c10, 0x3d11500),
    0x3d8d370: ((0x7bda30, 0x7bdca0, 0x7bdd98, 0x7bdd08), 0x3d8df00, 0x3d94a40),
    0x44e0810: ((0x7cfc80, 0x7cfef0, 0x7cffe8, 0x7cff58), 0x44e1180, 0x44e41b0),
    0x4871560: ((0x7f5ff8, 0x7f6268, 0x7f6360, 0x7f62d0), 0x48722a0, 0x487aad0),
    0x4f32560: ((0x918efc, 0x91916c, 0x919264, 0x9191d4), 0x4f32aa0, 0x4f34c40),
    0x51c0fd0: ((0x91d53c, 0x91d7ac, 0x91d8a4, 0x91d814), 0x51c17c0, 0x51c7040),
    0x53db290: ((0x923818, 0x923a88, 0x923b80, 0x923af0), 0x53db600, 0x53dcdc0),
    0x57e1600: ((0x935408, 0x935678, 0x935770, 0x9356e0), 0x57e1970, 0x57e4ab0),
}


def operands(tables, io_error, nested):
    outer, strings, decode, inner = [("", DATA, ("table", t)) for t in tables]
    io_error, nested = ("std..io..error..Error", PLT, io_error), (f"{CRATE}..tm..T", PLT, nested)
    return [outer, strings, FREE, FREE, io_error, FREE, decode, io_error, inner, io_error, nested, FREE, FREE,
            nested, FREE, base.RESUME]


TARGETS = {start: ("error_drop", PATTERN, operands(*rest)) for start, rest in COPIES_IN_NODE.items()}
# Every copy calls its own pair of nested drops, so every copy is a build of its own.
COPIES = {start: f"c{start:x}" for start in TARGETS}


def prepare(model):
    """Lay out the model so that cargo resolves every crate through [patch.crates-io] with zero registry access."""
    (model / "src").mkdir(parents=True)
    for name in SOURCES:
        target = model / ("src" if name.startswith(MODEL) else "") / Path(name).name
        target.write_bytes((HERE / name).read_bytes())


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        prepare(tmp / "model")
        for copy in sorted(COPIES.values()):
            subprocess.run([*FLAGS, "--cfg", copy], cwd=tmp / "model", check=True,
                           env=dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "deps")))
            out = tmp / copy
            out.mkdir()
            subprocess.run(["ar", "x", str(tmp / f"deps/release/lib{CRATE}.a")], cwd=out, check=True)
            for path in sorted(out.glob(f"{CRATE}-*.{CRATE}.*.o")):
                rows += [dict(row, copy=copy) for row in functions(last.Object(path.read_bytes()))]
    return rows


def functions(obj):
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not re.search(PATTERN + "17h", symbol):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        found = list(last.relocations(obj, section))
        starts = sorted({value + addend + 4 for _, kind, _, _, value, addend in found if kind == DATA})
        fields, data = [], {}
        for pos, kind, label, where, offset, addend in found:
            label = re.sub(r"\.llvm\.\d+$", "", label)
            if kind == DATA:
                first = offset + addend + 4
                end = next((s for s in starts if s > first), None)
                data[str(pos)] = dict(table=table(obj, section, obj.sections[where]["name"], first, end))
                # The four tables share one section.
                label += f"+{first:#x}"
            fields.append(dict(offset=pos, width=4, kind=kind, symbol=label, addend=addend))
        rows.append(dict(source=SOURCES[-1], symbol=symbol.split(".llvm.")[0], body=body.hex(), relocations=fields,
                         data=data, cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def table(obj, text, section, first, end):
    """Case offsets of the jump table that starts at `first` and ends at the next table."""
    held = obj.data[section]
    end = len(held) if end is None else end
    cells = [c for c in last.relocations(obj, section) if first <= c[0] < end]
    require([c[0] for c in cells] == list(range(first, end, 4)) and not any(held), "table cells")
    require(all(kind == 2 and obj.sections[index]["name"] == text for _, kind, _, index, _, _ in cells), "table target")
    return [value + addend - (at - first) for at, _, _, _, value, addend in cells]


# The shared check() and main() use these. `place` is the one of the vote packet.
base.HERE, base.SOURCES, base.TARGETS, base.COPIES, base.FLAGS = HERE, SOURCES, TARGETS, COPIES, FLAGS
base.compile_sources = compile_sources
check = base.check

if __name__ == "__main__":
    base.main()
