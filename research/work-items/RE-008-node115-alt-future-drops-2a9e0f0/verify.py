"""RE-008. Rebuild five drop functions of node #115 and compare whole FDEs outside relocation fields.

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
# GOT slot: the function its relative relocation names in #115.
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e1088: 0x15516f0, 0x64e7270: 0x5a8c9f0, 0x64e7200: 0x5a8ec60,
         0x64e7278: 0x5a8e3c0, 0x64e7280: 0x5a8e230, 0x64e7208: 0x5a8c110, 0x64e5be0: 0x5a8b8e0, 0x64e4cb8: 0x5a8e7c0,
         0x64e6eb0: 0x5a8c0f0, 0x64dfdb8: 0x5ce86d0, 0x64dfdc8: 0x5ce8da0}
SLOT_OF = {function: slot for slot, function in SLOTS.items()}
CLOSE = 0x64dfe78  # GOT slot of the imported libc function `close`
# Symbols without an address in their name: the only #115 address each may stand for.
NAMED = {"_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0, "registration_drop": 0x64e1088, "close": CLOSE,
         "_Unwind_Resume": 0x63f0a50, "Field$LT$futures..Stream$GT$": 0x2abac90, "Field$LT$futures..Counted$GT$": 0x5a3bd30,
         "Field$LT$futures..Record$GT$": 0x5a5b1e0}
STEP = "IntoIter$LT$K$C$V$C$A$GT$10dying_next"
FREE, ABORT, RESUME = ("_rjem_sdallocx", 0x64df4a0), ("panic_in_cleanup", 0x64df4c0), ("_Unwind_Resume", 0x63f0a50)
# Outbound uses real library types, so its relocations are listed in offset order.
OUTBOUND = [(".rodata._ZN4core3ptr39drop_in_place$LT$outbound..Outbound$GT$", 0x9357cc), ("Arc$LT$T$C$A$GT$9drop_slow", 0x64e4cb8),
            FREE, ("drop_in_place$LT$outbound..Parent$GT$", 0x57e26f0), ("drop_in_place$LT$outbound..Tc$GT$", 0x57e1d60),
            ("drop_in_place$LT$outbound..Stakes$GT$", 0x57e4580), (STEP, 0x51dda90), (STEP, 0x51dc470), FREE, (STEP, 0x51dcbd0),
            ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 0x5242510), ABORT,
            ("L1Map$LT$$u5b$u8$u3b$$u20$20$u5d$$C$u64$GT$", 0x57d88e0), RESUME, ABORT]
TABLE = (0x9357cc, 6)  # jump table of 0x57e22a0, one entry per variant that owns something
FUNCTIONS = [
    ("drop_in_place of a message to peers with Status inlined, seven variants", r"drop_in_place\$LT\$outbound\.\.Outbound\$GT\$", 0x57e22a0, 741),
    ("drop_in_place of an accept future { TcpStream, two connection states, four shared handles }", r"^drop_2a9e0f0$", 0x2a9e0f0, 570),
    ("drop_in_place of an accept future, second lock type", r"^drop_2a9fca0$", 0x2a9fca0, 570),
    ("Arc::drop_slow of a 0x6f0 B lock record with an optional named handle", r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", 0x5a8ec60, 430),
    ("drop_in_place of a channel task { counted receiver, sender, buffer, sleep }", r"^drop_5a3ede0$", 0x5a3ede0, 350),
]
CALLERS = {0x57e1f32: 0x57e22a0, 0x2ad593b: 0x2a9e0f0, 0x2ad55c2: 0x2a9fca0, 0x5a7d273: 0x5a3ede0}
VTABLES = {0x64478d8: 0x2a9e0f0, 0x64478b8: 0x2a9fca0, 0x64b8c40: 0x5a3ede0, 0x64e7200: 0x5a8ec60}
# Calls that #115 lists in no call-site entry (they never unwind) decide the shape of 0x5a3ede0.
CONTROL = ("futures.rs", 'slow! { "C": Counter', 'slow! { "C-unwind": Counter')


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        crate = tmp / "research/work-items" / HERE.name
        shutil.copytree(HERE, crate, ignore=shutil.ignore_patterns("target", "__pycache__"))
        (crate.parent / "RE-001-node115-lru-record-drop").symlink_to(HERE.parent / "RE-001-node115-lru-record-drop")
        if edit:
            path = crate / "src/bin" / edit[0]
            text = path.read_text()
            check(text.count(edit[1]) == 1, "control edit")
            path.write_text(text.replace(*edit[1:]))
        (tmp / "home").mkdir()
        env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "target"), CARGO_INCREMENTAL="0",
                   CARGO_BUILD_JOBS="4", RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--manifest-path",
                        str(crate / "Cargo.toml")], check=True, env=env, stderr=subprocess.DEVNULL)
        deps = tmp / "target/release/deps"
        blobs = [p.read_bytes() for name in ("futures", "outbound") for p in sorted(deps.glob(f"{name}-*.rcgu.o"))]
        return [Object(b) for b in blobs if b[:4] == b"\x7fELF"]


def destination(symbol):
    """The stand-ins of futures.rs carry the #115 address of the function they replace."""
    match = re.search(r"(drop|slow)_([0-9a-f]{7})(17h|$)", symbol)
    if match:
        address = int(match[2], 16)
        return match[0].split("17h")[0], address if match[1] == "drop" else SLOT_OF[address]
    names = [name for name in NAMED if name in symbol]
    check(len(names) == 1, symbol)
    return names[0], NAMED[names[0]]


def analyze(target, objects, role, pattern, start, size):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find(objects, pattern, size)
    body, fields, sites = obj.body(index), [], []
    relocs = list(obj.relocs(index))
    wanted = OUTBOUND if start == 0x57e22a0 else [destination(sym) for _, _, _, sym, *_ in relocs]
    for (want, dest), (off, typ, add, sym, *_) in zip(wanted, relocs, strict=True):
        kind = GOTPCREL if dest in SLOTS or dest == CLOSE else PC32 if dest == TABLE[0] else PLT32
        check(want in sym and typ == kind and add == -4 and body[off:off + 4] == bytes(4), (hex(start), hex(off), want, sym, typ))
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    if start == 0x57e22a0:
        jump_table(target, obj, index, relocs[0][4], start)
    record = dict(start=start, end=start + size, role=role, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                  source_body_sha256=sha(body), target_body_sha256=sha(actual), relocations=fields, sites=sites)
    return replay(target, record, body), body


def jump_table(target, obj, index, data, start):
    table, count = TABLE
    rows = list(obj.relocs(data))
    check(len(obj.body(data)) == 4 * count == 4 * len(rows), "table size")
    check(all(o == 4 * i and typ == PC32 and ndx == index for i, (o, typ, _, _, ndx, _) in enumerate(rows)), "table entries")
    built = [add + value - 4 * i for i, (_, _, add, _, _, value) in enumerate(rows)]
    raw = struct.unpack(f"<{count}i", target.read(".rodata", table, 4 * count))
    check(built == [table + delta - start for delta in raw], "jump table")


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    from elftools.elf.elffile import ELFFile
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        names = elf.get_section_by_name(".dynsym")
        found = [names.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_offset"] == CLOSE]
    check(found == ["close"], ("close slot", found))
    for site, dest in CALLERS.items():
        code = target.read(".text", site, 5)
        check(code[0] == 0xE8 and site + 5 + struct.unpack("<i", code[1:])[0] == dest, f"caller {site:#x}")
    for slot, dest in VTABLES.items():
        check(target.relative[slot] == dest, f"pointer {slot:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()} | {hex(CLOSE): "close"},
                direct_callers={hex(k): hex(v) for k, v in CALLERS.items()}, pointers={hex(k): hex(v) for k, v in VTABLES.items()})


def collect(target, objects):
    records, code = [], b""
    for unit in FUNCTIONS:
        record, body = analyze(target, objects, *unit)
        records.append(record | {"source_offset": len(code)})
        code += body
    return records, code


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    if sys.argv[1:] != ["--self-test"]:
        with ThreadPoolExecutor(3) as pool:
            one, two, changed = pool.map(build, (None, None, CONTROL))
        records, code = collect(target, one)
        check((records, code) == collect(target, two), "two fresh builds")
        obj, _, index = find(changed, "^drop_5a3ede0$")
        check(obj.body(index) != code[records[-1]["source_offset"]:], "source control must differ")
        files = ["Cargo.toml", "Cargo.lock", "src/bin/futures.rs", "src/bin/outbound.rs", "up/Cargo.toml", "up/src/lib.rs"]
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in files}, **known,
                   control=dict(edit=list(CONTROL), mutated_size=len(obj.body(index)), target_size=350), records=records)
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; the source control differs")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], "bytes,", c["raw_equal_bytes"], "raw-equal,", len(r["relocations"]), "fields:", r["role"])
    total = sum(r["end"] - r["start"] for r in doc["records"])
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in doc["records"])
    print(f"PASS {len(doc['records'])} FDEs, {total} bytes, {raw} raw-equal, 0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
