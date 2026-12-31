"""RE-008. Rebuild four consensus and node-runtime functions and two JSON-RPC functions and compare whole FDEs.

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

find, replay, self_test, rejected = lock_records.find, lock_records.replay, lock_records.self_test, lock_records.rejected
PC32, PLT32, GOTPCREL = 2, 4, 9
# GOT slot: the function its relative relocation names in #115.
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e1088: 0x15516f0,
         0x64e72b8: 0x5a8da20}
MALLOC, FREE = ("_rjem_malloc", GOTPCREL, 0x64df480), ("_rjem_sdallocx", GOTPCREL, 0x64df4a0)
NO_MEMORY, ABORT = ("handle_error", GOTPCREL, 0x64df498), ("panic_in_cleanup", GOTPCREL, 0x64df4c0)
RESUME, FIRST = ("_Unwind_Resume", PLT32, 0x63f0a50), ("ext_first", GOTPCREL, 0x64e1088)


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def call(want, dest):
    return want, PLT32, dest


NEXT_KEY = call("btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next", 0x51e3a10)
LOCK, WRITER, OPTIONAL = call("drop_5a39fb0", 0x5a39fb0), call("drop_5a4d200", 0x5a4d200), call("drop_5a5b1e0", 0x5a5b1e0)
STATE = [FREE, FREE, FREE, NEXT_KEY, FREE, NEXT_KEY, FREE, FIRST, LOCK, LOCK, FREE, WRITER, FREE, FREE, FREE, FIRST, LOCK, LOCK,
         OPTIONAL, FREE, RESUME, ABORT, ABORT]
HANDLES = call("IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 0x59d1000)
ZIP = [NO_MEMORY, MALLOC, HANDLES, call("drop_in_place$LT$alloc..vec..Vec$LT$$LP$zip_collect..Id", 0x5b0dd90), HANDLES, RESUME, ABORT]
STEP, PAIR = call("range_collect4next", 0x4e18c50), call("drop_in_place$LT$$LP$alloc..sync..Arc", 0x5b0b620)
RANGE = [STEP, NO_MEMORY, MALLOC, call("do_reserve_and_handle", 0x5963a10), STEP, PAIR, ABORT,
         call("drop_in_place$LT$alloc..vec..Vec$LT$$LP$alloc..sync..Arc", 0x5b0ffd0), PAIR, RESUME, ABORT]
ROW, ROWS = call("drop_277ff30", 0x277ff30), call("IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 0x2824570)
IN_PLACE = [call("IntoIter$LT$T$C$A$GT$$u20$as$u20$core..iter..traits..iterator..Iterator", 0x2705af0), ROW, ROWS, ROW,
            call("InPlaceDstDataSrcBufDrop", 0x23020f0), ROWS, RESUME, ABORT, ABORT]
VALUE, CODES = call("drop_in_place$LT$serde_json..value..Value$GT$", 0x17044a0), 0x47e0ec
OWNED = [call("to_raw_value", 0x173ea10), call("drop_in_place$LT$core..result..Result$LT$alloc..boxed..Box$LT$serde_json..raw..RawValue", 0x1703f30),
         VALUE, (".rodata", PC32, CODES), VALUE, FREE, RESUME, ABORT]
FROM_STR = [call("Deserializer$GT$15deserialize_map", 0x1707010), FREE, call("peek_error", 0x16ffc80), FREE, VALUE,
            call("failure..Failure$u20$as$u20$core..ops..drop..Drop", 0x17048c0), ABORT, FREE, RESUME]
NESTED = "SpecFromIterNested.*9from_iter"
# Role, codegen units, binary, symbol, #115 start and size, relocation sites.
FUNCTIONS = [
    ("Arc::drop_slow of a 0x730-byte consensus state { byte vector, ring-or-tree queue, handle, name, two lock records, "
     "optional writer record }", 16, "state_drop", "^drop_5a8da20$", 0x5a8da20, 903, STATE),
    ("Vec::from_iter of (32-byte id, Arc) from Zip<Copied<slice::Iter>, vec::IntoIter<Arc>>", 16, "zip_collect", NESTED,
     0x5acc6d0, 483, ZIP),
    ("Vec::from_iter of cloned (Arc, Arc) pairs from a range over two slices of 24-byte rows", 16, "range_collect", NESTED,
     0x5acca00, 625, RANGE),
    ("in-place collect of a filter_map over vec::IntoIter of 0x1b0-byte rows", 16, "in_place_collect", "from_iter_in_place",
     0x231b6f0, 303, IN_PLACE),
    ("JSON-RPC ErrorObject::owned with a serde_json::Value as data", 6, "json_edges", "json_edges5owned", 0x17023b0, 295, OWNED),
    ("serde_json::from_str of a 0x68-byte JSON-RPC reply", 4, "json_edges", "serde_json2de8from_str", 0x1700bd0, 445, FROM_STR)]
CALLERS = {0x4fae719: 0x5acc6d0, 0x5a5e1e4: 0x5acca00, 0x2e0a56e: 0x231b6f0, 0x174af02: 0x17023b0, 0x174ab57: 0x1700bd0}
BINS = {16: ("state_drop", "zip_collect", "range_collect", "in_place_collect"), 6: ("json_edges",), 4: ("json_edges",)}
VENDOR = "../../../src/node-runtime/vendor/serde_json-1.0.154/src/"
SOURCES = ("Cargo.toml", "Cargo.lock", "src/alloc.rs", *(f"src/bin/{b}.rs" for b in BINS[16] + BINS[4]), VENDOR + "de.rs", VENDOR + "raw.rs")
# A 24-byte id, and two error classes in the other order.
CONTROLS = [(16, "src/bin/zip_collect.rs", "pub struct Id([u64; 4]);", "pub struct Id([u64; 3]);"),
            (6, "src/bin/json_edges.rs", "MethodNotFound, Busy,", "Busy, MethodNotFound,")]


def build(job):
    units, edit = job[0], job[1:]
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
                   CARGO_BUILD_JOBS="4", CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units),
                   RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--manifest-path",
                        str(crate / "Cargo.toml"), *(a for b in BINS[units] for a in ("--bin", b))],
                       check=True, env=env, stderr=subprocess.DEVNULL)
        found = {}
        for b in BINS[units]:
            blobs = [p.read_bytes() for p in sorted((tmp / "target/release/deps").glob(b + "-*.rcgu.o"))]
            found[units, b] = [Object(x) for x in blobs if x[:4] == b"\x7fELF"]
        return found


def jump_table(target, obj, section, at, start, index, table):
    """Compare a compiled jump table with the one at `table` in #115; return its length."""
    entries = [(off, typ, add, sym) for off, typ, add, sym, *_ in obj.relocs(section)]
    check(at == 0 and [e[0] for e in entries] == list(range(0, len(obj.body(section)), 4)), "jump table fields")
    for off, typ, add, sym in entries:
        check(typ == PC32 and obj.names[index].endswith(sym.removeprefix(".text")), ("jump table entry", sym))
        check(struct.unpack("<i", target.read(".rodata", table + off, 4))[0] == start + add - off - table, ("jump table", off))
    return len(entries)


def analyze(target, objects, role, units, binary, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find(objects[units, binary], pattern, size)
    body, fields, sites, extra = obj.body(index), [], [], {}
    for (want, kind, dest), (off, typ, add, sym, section, at) in zip(edges, obj.relocs(index), strict=True):
        check(typ == kind and add == -4 and body[off:off + 4] == bytes(4) and want in sym, (hex(start), hex(off), want, sym, typ))
        if dest == CODES:
            extra["jump_table"] = dict(address=dest, equal_entries=jump_table(target, obj, section, at, start, index, dest))
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    record = dict(start=start, end=start + size, role=role, codegen_units=units, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                  source_body_sha256=sha(body), target_body_sha256=sha(actual), relocations=fields, sites=sites) | extra
    return replay(target, record, body), body


def collect(target, objects):
    records, code = [], b""
    for unit in FUNCTIONS:
        if unit[1:3] in objects:
            record, body = analyze(target, objects, *unit)
            records.append(record | {"source_offset": len(code)})
            code += body
    return records, code


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    for site, dest in CALLERS.items():
        code = target.read(".text", site, 5)
        check(code[0] == 0xE8 and site + 5 + struct.unpack("<i", code[1:])[0] == dest, f"caller {site:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()}, direct_callers={hex(s): hex(d) for s, d in CALLERS.items()})


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    if sys.argv[1:] != ["--self-test"]:
        with ThreadPoolExecutor(4) as pool:
            done = list(pool.map(build, [(u,) for u in BINS] * 2 + CONTROLS))
        one, two = ({k: v for d in part for k, v in d.items()} for part in (done[:3], done[3:6]))
        records, code = collect(target, one)
        check(len(records) == len(FUNCTIONS) and (records, code) == collect(target, two), "two fresh builds")
        for (units, *_), changed in zip(CONTROLS, done[6:], strict=True):
            check(rejected(lambda: collect(target, changed)), "source control must differ")
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in SOURCES}, **known,
                   controls=[dict(codegen_units=u, file=f, edit=edit, result="rejected") for u, f, *edit in CONTROLS], records=records)
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; both source controls are rejected")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], "bytes,", c["raw_equal_bytes"], "raw-equal,", len(r["relocations"]), "fields:", r["role"])
    total = sum(r["end"] - r["start"] for r in doc["records"])
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"])
    print(f"PASS {len(doc['records'])} FDEs, {total} bytes, {raw} raw-equal, 0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
