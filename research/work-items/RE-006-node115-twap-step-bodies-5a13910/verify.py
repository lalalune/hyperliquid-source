"""RE-006. Rebuild the TWAP step of both markets and compare four whole FDEs outside relocation fields.

    verify.py            two fresh offline builds (empty CARGO_HOME) must give rebuilt.hex and records.json again
    verify.py --write    the same, and store the results
    verify.py --self-test  replay the stored bodies and reject corrupted bodies, extents and destinations (no build)
"""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("lock_records", HERE.parent / "RE-008-node115-alt-lock-records-5a8bec0/verify.py")
lock_records = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lock_records)
from verify import Object, Target, SHA, ROOT, check, sha

find, replay, self_test = lock_records.find, lock_records.replay, lock_records.self_test
PC32, PLT32, GOTPCREL = 2, 4, 9
SIZE = 1625
# GOT slot: the function its relative relocation names in #115.
SLOTS = {0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0, 0x64e0fc0: 0x162a290, 0x64e0f70: 0x15ed960, 0x64e7858: 0x63f08e0}
ADD_TIME = ("NaiveTime22overflowing_add_signed", GOTPCREL, 0x64e0f78)
ADD_DAYS = ("NaiveDate8add_days", GOTPCREL, 0x64e0aa0)
SINCE = ("NaiveDateTime21signed_duration_since", GOTPCREL, 0x64e0fc0)
CEIL = ("ceil", GOTPCREL, 0x64e7858)
DURATION = ("duration_from_seconds", GOTPCREL, 0x64e0f70)
LAST = ("anon.", PC32, 0x4679d0)
# Constants the body loads: the compiled bytes must be the bytes at the #115 address.
CONSTANTS = {0x4679d0: struct.pack("<iII", 2147473118, 86399, 999999999), 0x458d50: struct.pack("<d", 1e9),
             0x459010: struct.pack("<d", float("inf")), 0x458cd8: struct.pack("<d", 30.0), 0x459718: struct.pack("<d", 60.0),
             0x459090: struct.pack("<d", 2.0**64), 0x459360: struct.pack("<d", 2.0**63), 0x458d58: struct.pack("<Q", 0x43EFFFFFFFFFFFFF)}


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def number(address):
    return ".LCPI", PC32, address


def edges(entry, resolver, finish, name):
    return [("L1Map$LT$K$C$V$GT$5entry", PLT32, entry), ("or_default", PLT32, resolver), ("binary_search_by", PLT32, 0x57f36b0),
            ADD_TIME, ADD_DAYS, LAST, SINCE, number(0x458d50), number(0x459010), number(0x458cd8), CEIL, number(0x458cd8), DURATION,
            ADD_TIME, ADD_DAYS, LAST, number(0x459718), number(0x459090), number(0x459360), number(0x458d58),
            (name, PLT32, finish), ("BinaryHeap$LT$T$C$A$GT$4push", PLT32, 0x4ecb990)]


PERP, SPOT = (0x4dc5ad0, 0x4da6d70), (0x4dc2040, 0x4da7360)
FUNCTIONS = [
    ("perpetual TWAP step", "PerpTracker7advance", 0x5a13910, edges(*PERP, 0x5a18190, "finish_perp")),
    ("spot TWAP step", "SpotTracker7advance", 0x5a13f70, edges(*SPOT, 0x5a18550, "finish_spot")),
    ("perpetual TWAP step, second copy", "PerpTracker7advance", 0x5a145d0, edges(*PERP, 0x5a17dd0, "finish_perp")),
    ("spot TWAP step, second copy", "SpotTracker7advance", 0x5a14c30, edges(*SPOT, 0x5a18840, "finish_spot")),
]
# The slice bodies of RE-006-twap-slice-115 call one copy each.
SLICES = {0x5a305e0: 0x5a145d0, 0x5a33760: 0x5a13910, 0x5a31640: 0x5a13f70, 0x5a32be0: 0x5a14c30}
# Catching up when the moment equals the block time must change the compiled body.
CONTROL = ("src/step.rs", "if due < now {", "if due <= now {")
SOURCES = ("Cargo.toml", "Cargo.lock", "base/Cargo.toml", "base/src/lib.rs", "base/src/time.rs", "src/main.rs", "src/step.rs")


def build(edit=None):
    # The temporary crate has the same depth as this directory, so its paths to src/ stay valid.
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        crate = tmp / "crate"
        shutil.copytree(HERE, crate, ignore=shutil.ignore_patterns("target", "__pycache__"))
        if edit:
            path = crate / edit[0]
            text = path.read_text()
            check(text.count(edit[1]) == 1, "control edit")
            path.write_text(text.replace(edit[1], edit[2]))
        (tmp / "home").mkdir()
        env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "target"), CARGO_INCREMENTAL="0",
                   CARGO_BUILD_JOBS="4", RUSTFLAGS="-Csave-temps")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--manifest-path",
                        str(crate / "Cargo.toml")], check=True, env=env, stderr=subprocess.DEVNULL)
        blobs = [p.read_bytes() for p in sorted((tmp / "target/release/deps").glob("*.rcgu.o"))]
        return [Object(b) for b in blobs if b[:4] == b"\x7fELF"]


def constant(objects, obj, symbol, section, value, length):
    """Bytes of a constant, which may be defined in another codegen unit."""
    if section == 0:
        found = [(o, s[2], s[3]) for o in objects for s in o.syms if s[0] == symbol and s[2]]
        check(len(found) == 1, symbol)
        obj, section, value = found[0]
    return obj.body(section)[value:value + length]


def analyze(target, objects, role, pattern, start, wanted):
    actual = target.body(start)
    check(len(actual) == SIZE, (hex(start), "whole FDE", len(actual)))
    obj, symbol, index = find(objects, pattern, SIZE)
    body, fields, sites = obj.body(index), [], []
    for (want, kind, dest), (off, typ, add, sym, section, value) in zip(wanted, obj.relocs(index), strict=True):
        check(typ == kind and add == -4 and body[off:off + 4] == bytes(4) and want in sym, (hex(start), hex(off), want, sym, typ))
        if dest in CONSTANTS:
            check(constant(objects, obj, sym, section, value, len(CONSTANTS[dest])) == CONSTANTS[dest], (hex(dest), "constant"))
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    record = dict(start=start, end=start + SIZE, role=role, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                  source_body_sha256=sha(body), target_body_sha256=sha(actual), relocations=fields, sites=sites)
    return replay(target, record, body), body


def collect(target, objects):
    records, code = [], b""
    for unit in FUNCTIONS:
        record, body = analyze(target, objects, *unit)
        records.append(record | {"source_offset": len(code)})
        code += body
    return records, code


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    for address, data in CONSTANTS.items():
        check(target.read(".rodata", address, len(data)) == data, f"constant {address:#x}")
    calls = {}
    for caller, dest in SLICES.items():
        code = target.body(caller)
        at = [i for i in range(len(code) - 4) if code[i] == 0xE8 and caller + i + 5 + struct.unpack_from("<i", code, i + 1)[0] == dest]
        check(len(at) >= 1, f"caller {caller:#x}")
        calls.update({hex(caller + i): hex(dest) for i in at})
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()}, constants={hex(k): v.hex() for k, v in CONSTANTS.items()},
                direct_callers=calls)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    if sys.argv[1:] != ["--self-test"]:
        with ThreadPoolExecutor(3) as pool:
            one, two, changed = pool.map(build, (None, None, CONTROL))
        records, code = collect(target, one)
        check((records, code) == collect(target, two), "two fresh builds")
        obj, _, index = find(changed, FUNCTIONS[0][1])
        edited, body = obj.body(index), code[:SIZE]
        differing = sum(a != b for a, b in zip(edited, body)) + abs(len(edited) - len(body))
        check(differing, "source control must differ")
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in SOURCES},
                   **known, control=dict(edit=list(CONTROL), edited_size=len(edited), differing_bytes=differing), records=records)
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; the source control differs")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], "bytes,", c["raw_equal_bytes"], "raw-equal,", len(r["relocations"]), "fields:", r["role"])
    total = sum(r["end"] - r["start"] for r in doc["records"])
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"])
    print(f"PASS {len(doc['records'])} FDEs, {total} bytes, {raw} raw-equal, 0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
