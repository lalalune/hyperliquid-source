#!/usr/bin/env python3
"""Compare the bridge deposit credit of node #115 (timed copy 0x54ee070, recording copy 0x54ee690) with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("deposit_credit_vote", ITEMS / "RE-010-node115-vote-event-handlers/verify.py")
vote = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vote)
base = vote.base
d, u, require = base.d, base.u, base.require
PLT, GOT, DATA = base.PLT, base.GOT, base.DATA
SOURCES = ("credit.rs", "events.rs", "main.rs")
COMMON = ["-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings"]
LIBRARY = ["--crate-type", "rlib", "--edition", "2021", "--crate-name", "probe", *COMMON, f"-Ccodegen-units={os.environ.get('DEPOSIT_CREDIT_CGU', '6')}", "-Clto=thin"]
BINARY = ["--crate-type", "bin", "--edition", "2021", "--crate-name", "app", "--emit=link", "-Clinker=true", *COMMON,
          "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps"]
FLAGS = ["credit.rs:", *LIBRARY, "main.rs:", *BINARY]

ERROR_DROP, EVENT_DROP = 0x44e0810, 0x5631820
OVERFLOW = ("overflow_event", GOT, (0x64e4ea8, 0x4524e40))
UNWRAP = ("", DATA, ("bytes", 0x7d3212, vote.UNWRAP))
UNWRAP_FAILED = ("unwrap_failed", GOT, (0x64df6a0, 0x1680c30))
MARK_ADD = ("", DATA, ("location", 0x6493a00))


def user_map(hash_fn, find_fn):
    return [("4hash", PLT, hash_fn), ("4find", PLT, find_fn)]


PLAN = [("finish_deposit", GOT, (0x64e7a50, 0x44d6680)),
        *user_map(0x4717440, 0x3ee6740), *user_map(0x4717440, 0x3ee69c0), *user_map(0x4ef4560, 0x4eff000),
        ("10or_default", PLT, 0x582c250), ("release_pending", PLT, 0x54ef2c0),
        ("", DATA, ("bytes", 0x451210, struct.pack("<4I", 0x43300000, 0x45300000, 0, 0))),
        ("", DATA, ("bytes", 0x450170, struct.pack("<2d", 2.0**52, 2.0**84))), vote.MILLION,
        ("drop_in_place", PLT, ERROR_DROP), ("6credit", PLT, 0x4472ea0), vote.MALLOC, vote.MEMCPY,
        ("6events6record", GOT, (0x64e6ad0, 0x3fbb2a0)),
        *user_map(0x4ef4560, 0x4eff000), ("10or_default", PLT, 0x582c250),
        ("", DATA, ("location", 0x648b9c0)), OVERFLOW,
        ("handle_alloc_error", GOT, (0x64df490, 0x141e251)),
        MARK_ADD, OVERFLOW, MARK_ADD, OVERFLOW,
        UNWRAP, ("", DATA, ("vtable", 0x648c5f8)), ("", DATA, ("location", 0x648b9a8)), UNWRAP_FAILED,
        UNWRAP, ("", DATA, ("unit_vtable", 0x648c598)), ("", DATA, ("location", 0x648ba38)), UNWRAP_FAILED,
        ("drop_in_place", PLT, ERROR_DROP), base.CLEANUP, ("drop_in_place", PLT, EVENT_DROP), base.RESUME]
# The recording copy pays waiting transfers through its own copy of the helper, logs through the real log function
# and hands the users vector over without a memcpy call.
RECORDING = [("release_pending", PLT, 0x54ef7b0) if o == ("release_pending", PLT, 0x54ef2c0) else
             ("6events6record", GOT, (0x64ebc18, 0x51fb310)) if o[0] == "6events6record" else o
             for o in PLAN if o != vote.MEMCPY]
TARGETS = {0x54ee070: ("credit", "5probe14credit_deposit", PLAN),
           0x54ee690: ("credit", "5probe14credit_deposit", RECORDING)}
COPIES = {0x54ee690: "recording"}


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe"],
                       cwd=HERE / "harness", check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        alloc, = deps.glob("libtikv_jemallocator-*.rlib")
        imap, = deps.glob("libindexmap-*.rlib")
        for copy in sorted(set(map(base.copy_of, TARGETS))):
            out = tmp / copy
            (out / "lib").mkdir(parents=True)
            for name in SOURCES:
                (out / name).write_bytes((HERE / name).read_bytes())
            rustc = ["rustc", "+1.95.0"]
            cfg = ["--cfg", copy]
            subprocess.run([*rustc, "--crate-type", "rlib", "--edition", "2021", "--crate-name", "events", *COMMON, *cfg,
                            "-Ccodegen-units=16", "events.rs"], cwd=out, check=True)
            subprocess.run([*rustc, *LIBRARY, *cfg, "--out-dir", "lib", "-L", f"dependency={deps}", "--extern",
                            f"tikv_jemallocator={alloc}", "--extern", f"indexmap={imap}", "--extern", "events=libevents.rlib",
                            "credit.rs"], cwd=out, check=True)
            subprocess.run([*rustc, *BINARY, *cfg, "-L", f"dependency={deps}", "-L", "lib", "-L", ".", "--extern",
                            "probe=lib/libprobe.rlib", "--extern", "events=libevents.rlib", "--extern",
                            f"tikv_jemallocator={alloc}", "main.rs"], cwd=out, check=True)
            for path in sorted(out.glob("*.rcgu.o")):
                blob = path.read_bytes()
                if blob[:4] == b"\x7fELF":
                    rows += [dict(row, copy=copy) for row in functions(vote.Object(blob))]
    return rows


def functions(obj):
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not any(re.search(p + "17h", symbol) for _, p, _ in TARGETS.values()):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        fields, data = [], {}
        for pos, kind, label, where, offset, addend in vote.relocations(obj, section):
            if not label:
                label = obj.sections[where]["name"]
            fields.append(dict(offset=pos, width=4, kind=kind, symbol=re.sub(r"\.llvm\.\d+$", "", label), addend=addend))
            if kind == DATA:
                data[str(pos)] = constant(obj, section, obj.sections[where]["name"], offset + addend + 4)
        rows.append(dict(source="credit.rs", symbol=symbol.split(".llvm.")[0], body=body.hex(), relocations=fields,
                         data=data, cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def constant(obj, text, section, start):
    """A panic location here points into merged strings, which the shared reader refuses."""
    held = obj.data[section]
    cells = list(vote.relocations(obj, section)) if ".rela" + section in obj.data else []
    if len(held) == 24 and start == 0 and [(c[0], c[1]) for c in cells] == [(0, 1)] and cells[0][2].startswith(".rodata.str"):
        return dict(bytes=held.hex(), pointers=[[0, cells[0][2]]])
    return vote.constant(obj, text, section, start)


def same_data(frames, relative, start, where, built):
    if where[0] != "unit_vtable":
        return SAME_DATA(frames, relative, start, where, built)
    address = where[1]
    words = struct.unpack("<4Q", bytes.fromhex(built["bytes"]))
    require(words[:3] == struct.unpack("<3Q", frames.read(address, 24)) == (0, 0, 1), "unit vtable words")
    (at, last), = built["pointers"]
    require(at == 24 and "fmt" in last and relative.get(address + 24) in frames.at, "unit vtable")


SAME_DATA, vote.same_data = vote.same_data, same_data
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY, base.COPIES = HERE, SOURCES, TARGETS, {}, COPIES
base.FLAGS, base.compile_sources, base.place = FLAGS, compile_sources, vote.place
check, place = base.check, vote.place

if __name__ == "__main__":
    base.main()
