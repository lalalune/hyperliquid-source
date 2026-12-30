"""RE-008. Rebuild five lock-record drop functions of node #115 and compare whole FDEs outside relocation fields.

    verify.py            two fresh offline builds (empty CARGO_HOME) must give rebuilt.hex and records.json again
    verify.py --write    the same, and store the results
    verify.py --self-test  replay the stored bodies and reject corrupted bodies, extents and destinations (no build)
"""
from concurrent.futures import ThreadPoolExecutor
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
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, compare, check, sha

PC32, PLT32, GOTPCREL = 2, 4, 9
FREE, CLEANUP, UNLIST, ADD = 0x64df4a0, 0x64df4c0, 0x64e1088, 0x64df520
SLOTS = {
    FREE: 0x635de30,     # _rjem_sdallocx
    CLEANUP: 0x1680cab,  # core::panicking::panic_in_cleanup
    UNLIST: 0x15516f0,   # registered: remove lock name and all incident ordering edges
    ADD: 0x1681da0,      # panic_const_add_overflow
}
SITES = {0x649eb50: (2676, 9), 0x649eaa8: (225, 43)}
SITE_FILE = b"/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.16.1/src/raw/mod.rs"
CALLERS = {0x4ec79e4: 0x4e50550, 0x5a8bfbd: 0x5a41320, 0x5a8c0a6: 0x5a41320}

free = ("_rjem_sdallocx", GOTPCREL, FREE)
unlist = ("registration_drop", GOTPCREL, UNLIST)
resume = ("_Unwind_Resume", PLT32, 0x63f0a50)
abort = ("panic_in_cleanup", GOTPCREL, CLEANUP)


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def call(want, dest):
    return want, PLT32, dest


def rows_edges(rows, observer, writer, record):
    seen = call("drop_5a39fb0", observer)
    return [call("Vec", rows), free, free, unlist, seen, seen, free, call("drop_5a4d200", writer), free, free, unlist,
            seen, seen, call("Record", record), resume, abort]


OBS_A, OBS_B = call("drop_4e4d950", 0x4e4d950), call("drop_5a39fb0", 0x5a39fb0)
ROWS = r"^drop_5a41320$"
FUNCTIONS = [
    ("drop_in_place of a lock record { BTreeMap-or-Vec<40 B row> payload, String, lock registration, two 0x2a8 B observers, "
     "optional writer record }", r"^drop_4e50550$", 0x4e50550, 338,
     [call("drop_5245460", 0x5245460), free, free, unlist, OBS_A, OBS_A, free, call("drop_4e50d90", 0x4e50d90), free, unlist,
      OBS_A, OBS_A, call("Record", 0x4e52340), resume, abort]),
    ("drop_in_place of a lock record { Vec<120 B row> payload, String, lock registration, two 0x2a8 B observers, optional "
     "writer record }", ROWS, 0x5a41320, 336, rows_edges(0x5b4d2c0, 0x5a39fb0, 0x5a4d200, 0x5a5b1e0)),
    ("the same lock record drop, second copy", ROWS, 0x2a9d3c0, 336, rows_edges(0x23297e0, 0x2a931a0, 0x2ab4880, 0x2ac80c0)),
    ("the same lock record drop, third copy", ROWS, 0x2c8a8e0, 336, rows_edges(0x23297e0, 0x2c820f0, 0x2c9a120, 0x2caaef0)),
    ("Arc::drop_slow of a 0x1498 B allocation with three lock records (LruCache payload inlined, Vec<120 B row>, Arc payload)",
     r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", 0x5a8bec0, 552,
     [call("LruCache", 0x4ecece0), free, free, unlist, OBS_B, OBS_B, free, call("drop_5a4d200", 0x5a4d200),
      call("drop_5a41320", 0x5a41320), call("drop_5a416b0", 0x5a416b0), free, ("anon.", PC32, 0x649eb50),
      ("anon.", PC32, 0x649eaa8), ("panic_const_add_overflow", GOTPCREL, ADD), call("drop_inner_table", 0x4ef9360), abort,
      free, unlist, OBS_B, OBS_B, call("Record", 0x5a5b1e0), call("drop_5a41320", 0x5a41320),
      call("drop_5a416b0", 0x5a416b0), free, resume, abort, abort]),
]
# A 112-byte row instead of the observed 120-byte row must change the compiled body.
CONTROL = ("pub struct RowT([u64; 15]);", "pub struct RowT([u64; 14]);")


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        # The manifest names vendored crates by relative path, so the copy sits next to this packet's siblings.
        manifest = HERE / "Cargo.toml"
        if edit:
            crate = tmp / "research/work-items/control"
            (crate / "src").mkdir(parents=True)
            (tmp / "src").symlink_to(ROOT / "src")
            (tmp / "research/work-items/RE-001-node115-lru-record-drop").symlink_to(HERE.parent / "RE-001-node115-lru-record-drop")
            for name in ("Cargo.toml", "Cargo.lock"):
                shutil.copy(HERE / name, crate / name)
            text = (HERE / "src/main.rs").read_text()
            check(text.count(edit[0]) == 1, "control edit")
            (crate / "src/main.rs").write_text(text.replace(*edit))
            manifest = crate / "Cargo.toml"
        (tmp / "home").mkdir()
        env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "target"), CARGO_INCREMENTAL="0",
                   CARGO_BUILD_JOBS="4", RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--manifest-path",
                        str(manifest)], check=True, env=env, stderr=subprocess.DEVNULL)
        blobs = [p.read_bytes() for p in sorted((tmp / "target/release/deps").glob("lockrec-*.rcgu.o"))]
        return [Object(b) for b in blobs if b[:4] == b"\x7fELF"]


def find(objects, pattern, size=None):
    found = [(o, name, i) for o in objects for name, kind, i, value, n in o.syms
             if kind == 2 and i and value == 0 and size in (None, n) and re.search(pattern, name)]
    check(len(found) == 1, (pattern, size, len(found)))
    return found[0]


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find(objects, pattern, size)
    body, fields, sites = obj.body(index), [], []
    for (want, kind, dest), (off, typ, add, sym, *_) in zip(edges, obj.relocs(index), strict=True):
        check(typ == kind and add == -4 and body[off:off + 4] == bytes(4) and want in sym, (hex(start), hex(off), want, sym, typ))
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    record = dict(start=start, end=start + size, role=role, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                  source_body_sha256=sha(body), target_body_sha256=sha(actual), relocations=fields, sites=sites)
    return replay(target, record, body), body


def replay(target, record, body):
    """Fill the fields with the #115 destinations; the result must be the complete #115 FDE."""
    start, actual, linked = record["start"], target.body(record["start"]), bytearray(body)
    check(record["end"] - start == len(actual) == len(body), (hex(start), "extent"))
    for field, site in zip(record["relocations"], record["sites"], strict=True):
        struct.pack_into("<i", linked, field["offset"], site["destination"] + field["addend"] - start - field["offset"])
    result = compare(body, actual, record["relocations"])
    check(result["relocation_qualified"] and linked == actual, (hex(start), "bytes"))
    return record | {"comparison": result}


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    for site, (line, column) in SITES.items():
        length, got_line, got_column = struct.unpack("<QII", target.read(".data.rel.ro", site + 8, 16))
        name = target.read(".rodata", target.relative[site], length)
        check((name, got_line, got_column) == (SITE_FILE, line, column), f"location {site:#x}")
    for site, dest in CALLERS.items():
        code = target.read(".text", site, 5)
        check(code[0] == 0xE8 and site + 5 + struct.unpack("<i", code[1:])[0] == dest, f"caller {site:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()},
                locations={hex(k): f"{SITE_FILE.decode()}:{a}:{b}" for k, (a, b) in SITES.items()},
                direct_callers={hex(s): hex(d) for s, d in CALLERS.items()})


def collect(target, objects):
    records, code, seen = [], b"", {}
    for unit in FUNCTIONS:
        record, body = analyze(target, objects, *unit)
        if body not in seen:
            seen[body] = len(code)
            code += body
        records.append(record | {"source_offset": seen[body]})
    return records, code


def rejected(action):
    try:
        action()
    except (ValueError, KeyError):
        return True
    return False


def self_test(target, doc, code):
    flips = 0
    for r in doc["records"]:
        size = r["end"] - r["start"]
        body = code[r["source_offset"]:r["source_offset"] + size]
        check(sha(body) == r["source_body_sha256"], "stored body")
        check(replay(target, r, body)["comparison"] == r["comparison"], "stored comparison")
        for at in range(size):
            bad = bytearray(body)
            bad[at] ^= 1
            masked = any(f["offset"] <= at < f["offset"] + 4 for f in r["relocations"])
            check(masked or not compare(bytes(bad), target.body(r["start"]), r["relocations"])["relocation_qualified"], (at, "flip"))
            flips += not masked
        for k in range(len(r["sites"])):
            moved = [dict(s, destination=s["destination"] + (i == k)) for i, s in enumerate(r["sites"])]
            check(rejected(lambda: replay(target, r | {"sites": moved}, body)), "moved destination")
        check(rejected(lambda: replay(target, r, body[:-1])), "short body")
        check(rejected(lambda: replay(target, r | {"start": r["start"] + 1, "end": r["end"] + 1}, body)), "shifted start")
    return flips


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    if sys.argv[1:] != ["--self-test"]:
        with ThreadPoolExecutor(3) as pool:
            one, two, changed = pool.map(build, (None, None, CONTROL))
        records, code = collect(target, one)
        check((records, code) == collect(target, two), "two fresh builds")
        obj, _, index = find(changed, ROWS)
        check(obj.body(index) != target.body(0x5a41320), "source control must differ")
        files = ["Cargo.toml", "Cargo.lock", "src/main.rs"]
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in files}, **known,
                   control=dict(edit=list(CONTROL), mutated_size=len(obj.body(index)), target_size=336), records=records)
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; the source control differs")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], "bytes,", c["raw_equal_bytes"], "raw-equal,", len(r["relocations"]), "fields:", r["role"])
    total = sum(r["end"] - r["start"] for r in doc["records"])
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"])
    print(f"PASS {len(doc['records'])} FDEs, {total} bytes, {raw} raw-equal, 0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
