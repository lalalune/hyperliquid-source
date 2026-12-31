"""RE-008. Rebuild the drops of four owners and compare five whole FDEs outside relocation fields.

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
PLT32, GOTPCREL = 4, 9
# GOT slot: the function its relative relocation names in #115.
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e7208: 0x5a8c110, 0x64e7210: 0x5a8e090, 0x64e7218: 0x5a8eb50,
         0x64e5be0: 0x5a8b8e0}
SLOT_OF = {function: slot for slot, function in SLOTS.items()}
# Symbols without an address in their name: the only #115 address each may stand for.
NAMED = {"_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0, "_Unwind_Resume": 0x63f0a50,
         "drop_in_place$LT$owner_drops..Element$GT$": 0x2311c70, "btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next": 0x2447f90,
         "btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop": 0x2480c00,
         "vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop": 0x3d63400}
# 0x2a96f10 is the same body in a second copy of the state drop. These callees have copies of their own; the rest are shared.
COPY = {0x2e066f0: 0x2ac9620, 0x2de6400: 0x2aa4640, 0x2ddbc50: 0x2a9a9d0, 0x2e02be0: 0x2ac3360, 0x2df9c40: 0x2ab4880,
        0x2de5f30: 0x2aa4440, 0x2ddff80: 0x2a9f7c0, 0x2de43e0: 0x2aa2d70, 0x2ddee30: 0x2a9e4d0, 0x2dfe7a0: 0x2abc340}
STATE = "drop_in_place of a consensus state part { four ring-or-tree maps, two trees, sender, three handles, named writer }"
FUNCTIONS = [
    (STATE, "^drop_2dd9aa0$", 0x2dd9aa0, 1160, {}),
    (STATE + ", second copy", "^drop_2dd9aa0$", 0x2a96f10, 1160, COPY),
    ("<Vec<T> as Drop>::drop, T = { optional tree, large value } of 0xe0 bytes", "^drop_2324ec0$", 0x2324ec0, 359, {}),
    ("<vec::IntoIter<(M, M)> as Iterator>::fold of a Vec<()> extend that drops each pair, M = tree or 20-byte rows",
     r"vec\.\.into_iter\.\.IntoIter.*Iterator\$GT\$4fold", 0x3d3a500, 595, {}),
    ("drop_in_place of a rayon StackJob { input vectors, JobResult of an optional named handle }", "^drop_5a59b10$", 0x5a59b10, 455, {}),
]
CALLERS = {0x2dd8fca: 0x2dd9aa0, 0x2a955ea: 0x2a96f10, 0x22fa1a7: 0x2324ec0,
           0x3d9bdc9: 0x3d3a500, 0x59eaf8a: 0x5a59b10}
# Without the guard the capacity is read again after the handle is released, which #115 does not do.
CONTROL = ("Held { capacity: self.bytes.capacity(), pointer }", "Buffer::<1>(self as *mut Self as *mut u8)")


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        crate = tmp / "crate"
        shutil.copytree(HERE, crate, ignore=shutil.ignore_patterns("target", "__pycache__"))
        if edit:
            path = crate / "src/main.rs"
            text = path.read_text()
            check(text.count(edit[0]) == 1, "control edit")
            path.write_text(text.replace(*edit))
        (tmp / "home").mkdir()
        env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "target"), CARGO_INCREMENTAL="0",
                   CARGO_BUILD_JOBS="4", RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--manifest-path",
                        str(crate / "Cargo.toml")], check=True, env=env, stderr=subprocess.DEVNULL)
        blobs = [p.read_bytes() for p in sorted((tmp / "target/release/deps").glob("owner_drops-*.rcgu.o"))]
        return [Object(b) for b in blobs if b[:4] == b"\x7fELF"]


def destination(symbol):
    """The stand-ins of main.rs carry the #115 address of the function they replace."""
    match = re.search(r"(drop|slow|next)_([0-9a-f]{7})(17h|$)", symbol)
    if match:
        address = int(match[2], 16)
        return match[0].split("17h")[0], SLOT_OF[address] if match[1] == "slow" else address
    names = [name for name in NAMED if name in symbol]
    check(len(names) == 1, symbol)
    return names[0], NAMED[names[0]]


def analyze(target, objects, role, pattern, start, size, copy):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find(objects, pattern, size)
    body, fields, sites = obj.body(index), [], []
    for off, typ, add, sym, *_ in obj.relocs(index):
        name, dest = destination(sym)
        dest = copy.get(dest, dest)
        kind = GOTPCREL if dest in SLOTS else PLT32
        check(typ == kind and add == -4 and body[off:off + 4] == bytes(4), (hex(start), hex(off), sym, typ))
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=name, destination=dest))
    record = dict(start=start, end=start + size, role=role, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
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
    for site, dest in CALLERS.items():
        code = target.read(".text", site, 5)
        check(code[0] in (0xE8, 0xE9) and site + 5 + struct.unpack("<i", code[1:])[0] == dest, f"caller {site:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()}, direct_callers={hex(k): hex(v) for k, v in CALLERS.items()})


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    if sys.argv[1:] != ["--self-test"]:
        with ThreadPoolExecutor(3) as pool:
            one, two, changed = pool.map(build, (None, None, CONTROL))
        records, code = collect(target, one)
        check((records, code) == collect(target, two), "two fresh builds")
        obj, _, index = find(changed, "^drop_5a59b10$")
        edited, body = obj.body(index), code[records[-1]["source_offset"]:]
        differing = sum(a != b for a, b in zip(edited, body)) + abs(len(edited) - len(body))
        check(differing, "source control must differ")
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in ("Cargo.toml", "Cargo.lock", "src/main.rs")},
                   **known, control=dict(edit=list(CONTROL), edited_size=len(edited), differing_bytes=differing), records=records)
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; the source control differs")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], "bytes,", c["raw_equal_bytes"], "raw-equal,", len(r["relocations"]), "fields:", r["role"])
    total = sum(r["end"] - r["start"] for r in doc["records"])
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"])
    print(f"PASS {len(doc['records'])} FDEs, {total} bytes, {raw} raw-equal, 0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
