"""RE-012. Rebuild the start of the slow abci_state driver thread (0x5a6cbc0) and the drop of its closure (0x5a579d0).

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
MEMCPY = 0x64df508
# GOT slot: the function its relative relocation names in #115.
SLOTS = {0x64df480: 0x6355830, 0x64df590: 0x63577f0, 0x64df490: 0x141e251, 0x64df4c0: 0x1680cab, 0x64ebca0: 0x5649df0,
         0x64e1750: 0x15d63c0, 0x64e7270: 0x5a8c9f0, 0x64e7200: 0x5a8ec60, 0x64e7250: 0x5a8cdb0, 0x64e6eb0: 0x5a8c0f0,
         0x64e7458: 0x5a6cbc0}
QUEUE, THREAD, VTABLE = 0x93afd9, 0x93afe8, 0x64b8a00
STRINGS = {QUEUE: b"slow abci block", THREAD: b"node slow abci_state driver"}
DRIVER, CLOSURE = 0x5a34440, 0xb8
MALLOC, MALLOCX = ("_rjem_malloc", GOTPCREL, 0x64df480), ("_rjem_mallocx", GOTPCREL, 0x64df590)
COPY, NO_MEMORY = ("memcpy", GOTPCREL, MEMCPY), ("handle_alloc_error", GOTPCREL, 0x64df490)
ABORT, RESUME = ("panic_in_cleanup", GOTPCREL, 0x64df4c0), ("_Unwind_Resume", PLT32, 0x63f0a50)
SLOW = "Arc$LT$T$C$A$GT$9drop_slow"


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def slow(address, slot):
    return f"slow_{address:x}", GOTPCREL, slot


A, B, C, COUNT = slow(0x5a8c9f0, 0x64e7270), slow(0x5a8ec60, 0x64e7200), slow(0x5a8cdb0, 0x64e7250), slow(0x5a8c0f0, 0x64e6eb0)
REQUEST = ("drop_request", PLT32, 0x5a4bab0)
START = [("ext_flag", GOTPCREL, 0x64ebca0), MALLOC, MALLOCX, COPY, MALLOC, (".rodata", PC32, QUEUE), MALLOC, COPY,
         (".rodata", PC32, THREAD), (".data.rel.ro", PC32, VTABLE), ("ext_spawn", GOTPCREL, 0x64e1750),
         NO_MEMORY, NO_MEMORY, NO_MEMORY, NO_MEMORY, ("start..$u7b$$u7b$closure", PLT32, 0x5a579d0),
         ("drop_in_place$LT$slow_abci_start..Sender", PLT32, 0x5a5a300), ABORT, ("mpsc..chan..Rx$LT$", PLT32, 0x5a3e040),
         ("UnboundedSender$LT$", PLT32, 0x5a3db20), ABORT, ("mpsc..chan..Chan$LT$", PLT32, 0x5a42870), ABORT,
         (SLOW, GOTPCREL, 0x64e7250), ("drop_in_place$LT$slow_abci_start..Request", PLT32, 0x5a4bab0), (SLOW, GOTPCREL, 0x64e7200),
         (SLOW, GOTPCREL, 0x64e7270), RESUME, ABORT]
DROP = [A, REQUEST, ("drop_receiver", PLT32, 0x5a3e040), COUNT, C, B, REQUEST, COUNT, ("drop_receiver_glue", PLT32, 0x5a5a2a0), C, B,
        RESUME, ABORT]
FUNCTIONS = [("start of the node slow abci_state driver thread with its slow abci block channel", "slow_abci_start5start", 0x5a6cbc0, 999, START),
             ("drop of the closure of the node slow abci_state driver thread", "drop_5a579d0", 0x5a579d0, 276, DROP)]
SOURCES = ("Cargo.toml", "Cargo.lock", "src/main.rs", "up/Cargo.toml", "up/src/lib.rs",
           "../../../src/net-utils/vendor/tokio-1.53.1/src/sync/mpsc/chan.rs",
           "../../../src/net-utils/vendor/tokio-1.53.1/src/sync/mpsc/list.rs")
# A 96-byte message needs another block size.
CONTROL = ("up/src/lib.rs", "pub struct Message(Vec<Row>, [u64; 8]);", "pub struct Message(Vec<Row>, [u64; 9]);")


def build(edit=None):
    # The temporary crate has the same depth as this directory, so its paths to src/net-utils/vendor stay valid.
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
                   CARGO_BUILD_JOBS="4", RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--manifest-path",
                        str(crate / "Cargo.toml")], check=True, env=env, stderr=subprocess.DEVNULL)
        blobs = [p.read_bytes() for p in sorted((tmp / "target/release/deps").glob("slow_abci_*.rcgu.o"))]
        return [Object(b) for b in blobs if b[:4] == b"\x7fELF"]


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find(objects, pattern, size)
    body, fields, sites = obj.body(index), [], []
    for (want, kind, dest), (off, typ, add, sym, section, _) in zip(edges, obj.relocs(index), strict=True):
        check(typ == kind and add == -4 and body[off:off + 4] == bytes(4) and want in sym, (hex(start), hex(off), want, sym, typ))
        if dest in STRINGS:
            check(obj.body(section) == STRINGS[dest], (hex(dest), "string"))
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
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


def imported(target, slot):
    """Name of the symbol a GOT slot is bound to (R_X86_64_GLOB_DAT)."""
    s, symbols, names = (target.sections[n] for n in (".rela.dyn", ".dynsym", ".dynstr"))
    for va, info, _ in struct.iter_unpack("<QQq", target.image[s["offset"]:s["offset"] + s["size"]]):
        if va == slot and info & 0xffffffff == 6:
            name, = struct.unpack_from("<I", target.image, symbols["offset"] + 24 * (info >> 32))
            at = names["offset"] + name
            return target.image[at:target.image.index(0, at)].decode()


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    check(imported(target, MEMCPY) == "memcpy", "memcpy slot")
    for va, text in STRINGS.items():
        check(target.read(".rodata", va, len(text)) == text, f"string {va:#x}")
    # Vtable of the boxed closure: drop, size, alignment, call.
    check(target.relative[VTABLE] == 0x5a579d0 and target.relative[VTABLE + 24] == DRIVER, "vtable functions")
    check(struct.unpack("<QQ", target.read(".data.rel.ro", VTABLE + 8, 16)) == (CLOSURE, 8), "vtable layout")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()} | {hex(MEMCPY): "memcpy"},
                strings={hex(k): v.decode() for k, v in STRINGS.items()},
                closure_vtable=dict(address=hex(VTABLE), drop="0x5a579d0", size=CLOSURE, align=8, call=hex(DRIVER)))


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    if sys.argv[1:] != ["--self-test"]:
        with ThreadPoolExecutor(3) as pool:
            one, two, changed = pool.map(build, (None, None, CONTROL))
        records, code = collect(target, one)
        check((records, code) == collect(target, two), "two fresh builds")
        check(rejected(lambda: collect(target, changed)), "source control must differ")
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in SOURCES}, **known,
                   control=dict(file=CONTROL[0], edit=list(CONTROL[1:]), result="rejected"), records=records)
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; the source control is rejected")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], "bytes,", c["raw_equal_bytes"], "raw-equal,", len(r["relocations"]), "fields:", r["role"])
    total = sum(r["end"] - r["start"] for r in doc["records"])
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"])
    print(f"PASS {len(doc['records'])} FDEs, {total} bytes, {raw} raw-equal, 0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
