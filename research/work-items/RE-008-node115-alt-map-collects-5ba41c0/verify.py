"""RE-008. Rebuild five Vec::from_iter monomorphizations and compare seven whole FDEs outside relocation fields.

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
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
# Symbol part: the only #115 address it may stand for. The per-function callees are listed with the functions.
COMMON = {"_rjem_malloc": 0x64df480, "7raw_vec12handle_error": 0x64df498, "_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0,
          "_Unwind_Resume": 0x63f0a50, "reserve21do_reserve_and_handle": 0x5963a10}
NEXT, ITER = "IntoIter$LT$K$C$V$C$A$GT$10dying_next", "drop_in_place$LT$core..iter..adapters..map..Map$LT$map_collects..MapIntoIter"
TREE = "btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
GUARD, VEC = "..Drop$GT$..drop..DropGuard", "drop_in_place$LT$alloc..vec..Vec$LT$$LP$"
NAME = r"Vec\$LT\$T\$GT\$.*spec_from_iter_nested.*9from_iter"
FUNCTIONS = [
    ("Vec<(K, V)>::from_iter over a ring-or-tree map of 20-byte keys and references to 12-byte values", 0x5ba41c0, 1216,
     {NEXT: 0x51dcbd0, ITER: 0x5b1a940}),
    ("Vec<V>::from_iter over the 72-byte values of a ring-or-tree map with 20-byte keys", 0x5acb4f0, 1509,
     {NEXT: 0x51dda90, ITER: 0x5b1a2c0}),
    ("Vec<K>::from_iter over the 20-byte keys of a ring-or-tree map with 8-byte values", 0x5ba1dd0, 1122,
     {NEXT: 0x51dcbd0, ITER: 0x5b19e30}),
    ("Vec<(u32, Vec<16 B>)>::from_iter over a BTreeMap", 0x5b9ed90, 662, {NEXT: 0x51dcbd0, TREE: 0x5252da0, VEC: 0x5b128a0}),
    ("Vec<(u32, Vec<16 B>)>::from_iter over a BTreeMap, second copy", 0x5b908b0, 662,
     {NEXT: 0x51dcbd0, TREE: 0x5252da0, VEC: 0x5b128a0}),
    ("Vec<(20 B, 88 B)>::from_iter over a BTreeMap", 0x5ba5650, 783,
     {NEXT: 0x51e27a0, TREE: 0x5252240, GUARD: 0x51be210, VEC: 0x5b0fb90, "drop_record": 0x51c79a0}),
    ("Vec<(20 B, 88 B)>::from_iter over a BTreeMap, other 88-byte value", 0x5b740b0, 783,
     {NEXT: 0x51e27a0, TREE: 0x5255280, GUARD: 0x51be1b0, VEC: 0x5b0fae0, "drop_record": 0x51c7930}),
]
CALLERS = {0x4dff129: 0x5ba41c0, 0x56472bd: 0x5acb4f0, 0x5345dea: 0x5ba1dd0, 0x4dc4784: 0x5b9ed90, 0x4dc24e4: 0x5b908b0,
           0x4dc194a: 0x5ba5650, 0x4dc5f5a: 0x5b740b0}
# Without the niche the row iterator has no early end, and the collect of 0x5ba41c0 has another size.
CONTROL = ("tag: NonZeroU32,", "tag: u32,")


def _strict_object_pairs_216_2234(pairs):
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
        blobs = [p.read_bytes() for p in sorted((tmp / "target/release/deps").glob("map_collects-*.rcgu.o"))]
        return [Object(b) for b in blobs if b[:4] == b"\x7fELF"]


def destination(symbol, callees):
    names = COMMON | callees
    found = [name for name in names if name in symbol]
    check(len(found) == 1, symbol)
    return found[0], names[found[0]]


def analyze(target, objects, role, start, size, callees):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find(objects, NAME, size)
    body, fields, sites = obj.body(index), [], []
    for off, typ, add, sym, *_ in obj.relocs(index):
        name, dest = destination(sym, callees)
        check(typ == (GOTPCREL if dest in SLOTS else PLT32) and add == -4 and body[off:off + 4] == bytes(4), (hex(start), hex(off), sym, typ))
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
        sizes = [size for o in changed for name, _, _, _, size in o.syms if size and re.search(NAME, name)]
        check(sizes and 1216 not in sizes, "source control must differ")
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in ("Cargo.toml", "Cargo.lock", "src/main.rs")},
                   **known, control=dict(edit=list(CONTROL), edited_sizes=sorted(sizes)), records=records)
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; the source control differs")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], "bytes,", c["raw_equal_bytes"], "raw-equal,", len(r["relocations"]), "fields:", r["role"])
    total = sum(r["end"] - r["start"] for r in doc["records"])
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"])
    print(f"PASS {len(doc['records'])} FDEs, {total} bytes, {raw} raw-equal, 0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
