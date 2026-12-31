"""RE-008 #3926. Rebuild 8 consensus BTree/sort/dedup/verify/drop FDEs and compare whole #115 FDEs."""
import json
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

PLT32, GOTPCREL = 4, 9
MEMCMP, INIT12, SDALLOCX, CLEANUP_SLOT, ARC_A, ARC_B = (
    0x64dfb50, 0x64e0990, 0x64df4a0, 0x64df4c0, 0x64e4f98, 0x64e4fa0,
)
SLOTS = {
    INIT12: 0x1629690,
    SDALLOCX: 0x635de30,
    CLEANUP_SLOT: 0x1680cab,
    ARC_A: 0x5a8d7c0,
    ARC_B: 0x5a8b3e0,
}

FLAGS = [
    "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
    "-Cembed-bitcode=yes", "-Ldependency=out", "--out-dir=out",
]
BUILDS = {
    "out": [
        FLAGS + ["-Ccodegen-units=1", "--crate-type=rlib", "--crate-name=extcrate", "extcrate.rs"],
        FLAGS + [
            "-Ccodegen-units=4", "-Clto=thin", "--crate-type=bin", "--crate-name=main",
            "-Csave-temps", "--extern=extcrate=out/libextcrate.rlib",
            "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs",
        ],
    ],
}

FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX)
CLEANUP = ("panic_in_cleanup", GOTPCREL, CLEANUP_SLOT)
RESUME = ("_Unwind_Resume", PLT32, 0x63f0a50)
DROP_A = ("Arc$LT$T$C$A$GT$9drop_slow", GOTPCREL, ARC_A)
DROP_B = ("Arc$LT$T$C$A$GT$9drop_slow", GOTPCREL, ARC_B)

# (build, role, symbol_pattern, #115 start, size, edges)
FUNCTIONS = [
    ("out", "BTreeSet<[u8; 20]>::contains (20-byte validator/address set lookup)", r"^contains_4dffb70$",
     0x4dffb70, 197, [("memcmp", GOTPCREL, MEMCMP)]),
    ("out", "Stack-init + 5-pointer call wrapper (consensus server helper)", r"^call_5a722f0$",
     0x5a722f0, 102, [("ext_init_12", GOTPCREL, INIT12), ("Sub1083run", PLT32, 0x4de2150)]),
    ("out", "2-level coroutine drop (+0xf70/+0xf6a/+0xf69 flag reset)", r"^drop_5a47350$",
     0x5a47350, 97, [("drop_5a55a90", PLT32, 0x5a55a90), ("drop_5a55a90", PLT32, 0x5a55a90),
                     ("drop_5a3ef40", PLT32, 0x5a3ef40), RESUME]),
    ("out", "Coroutine drop (+0xcfc: +0x150, +0x80, String@+0x118)", r"^drop_5a3a2c0$",
     0x5a3a2c0, 158, [("drop_5a41550", PLT32, 0x5a41550), ("drop_5a50650", PLT32, 0x5a50650),
                      FREE, FREE, RESUME, ("drop_5a505e0", PLT32, 0x5a505e0), RESUME, CLEANUP]),
    ("out", "insertion_sort_shift_left on (u64, &(i32, u32, u32)) (node115-indirect-triplet-insert)",
     r"insertion_sort_shift_left", 0x26d4280, 246, []),
    ("out", "Verify two-Arc owner bundle (node115-certificate-caller/owners.rs)", r"^wrap_5b2b500$",
     0x5b2b500, 223, [("verify_4fadcc0", PLT32, 0x4fadcc0), DROP_A, DROP_B, DROP_B, CLEANUP,
                      ("drop_in_place", PLT32, 0x5b0b620), RESUME, CLEANUP]),
    ("out", "Vec<([u8; 20], [u8; 12])>::dedup_by keep-last (node115-adjacent-last)",
     r"^trigger_dedup_32$", 0x5b2d510, 312, []),
    ("out", "Vec<([u8; 20], [u8; 42])>::dedup_by keep-last (62-byte record compaction)",
     r"^trigger_dedup_62$", 0x5b2d310, 510, []),
]


def imported(target, slot):
    table, dynsym, names = (target.sections[n] for n in (".rela.dyn", ".dynsym", ".dynstr"))
    symbol, = [info >> 32 for va, info, _ in struct.iter_unpack(
        "<QQq", target.image[table["offset"]:table["offset"] + table["size"]])
        if va == slot and info & 0xffffffff == 6]
    at = names["offset"] + struct.unpack_from("<I", target.image, dynsym["offset"] + 24 * symbol)[0]
    return target.image[at:target.image.index(b"\0", at)].decode()


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for src in (HERE / "source").iterdir():
            if edit and src.name == edit[0]:
                text = src.read_text()
                check(text.count(edit[1]) == 1, f"control edit match in {src.name}")
                (tmp / src.name).write_text(text.replace(edit[1], edit[2]))
            else:
                shutil.copy(src, tmp / src.name)
        results = {}
        for name, commands in BUILDS.items():
            (tmp / name).mkdir()
            for cmd in commands:
                subprocess.run(cmd, check=True, cwd=tmp, stderr=subprocess.DEVNULL)
            results[name] = [p.read_bytes() for p in sorted((tmp / name).glob("main.*.rcgu.o"))]
        return results


def find_symbol(objects, pattern, size):
    matches = []
    for obj in objects:
        for name, kind, index, value, found in obj.syms:
            if kind == 2 and index and value == 0 and found == size and re.search(pattern, name):
                matches.append((obj, name, index))
    check(len(matches) == 1, (pattern, size, len(matches)))
    return matches[0]


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find_symbol(objects, pattern, size)
    body = obj.body(index)
    linked = bytearray(body)
    fields, sites = [], []
    try:
        rels = list(obj.relocs(index))
    except KeyError:
        rels = []
    for (want, kind, dest), (off, typ, add, sym, *_) in zip(edges, rels, strict=True):
        check(typ == kind and add == -4 and body[off:off+4] == bytes(4) and want in sym,
              (hex(start), "RELA field", want, sym, typ, kind))
        struct.pack_into("<i", linked, off, dest + add - start - off)
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, (hex(start), "prediction"))
    masked = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
    for pos in range(size):
        changed = bytearray(actual)
        changed[pos] ^= 1
        accepted = compare(body, changed, fields)["relocation_qualified"]
        check(accepted == (pos in masked) and changed != linked, (hex(start), pos, "corruption control"))
    return dict(
        start=start,
        end=start + size,
        role=role,
        symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
        source_body_sha256=sha(body),
        target_body_sha256=sha(actual),
        prediction_sha256=sha(linked),
        comparison=result,
        relocations=fields,
        sites=sites,
    ), body


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    check(imported(target, MEMCMP) == "memcmp", "memcmp import")
    inv_path = HERE.parent / "RE-008-node115-consensus-mapped-inventory/inventory.tsv"
    inv_starts = {int(line.split("\t")[0], 16) for line in inv_path.read_text().splitlines()[1:] if line.strip()}
    check(inv_starts.issuperset(row[3] for row in FUNCTIONS), "mapped inventory membership")
    return dict(
        got={hex(k): hex(v) for k, v in SLOTS.items()},
        imports={hex(MEMCMP): "memcmp"},
    )


def rebuild(target, edit=None):
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    records, code = [], b""
    for name, *unit in FUNCTIONS:
        record, body = analyze(target, objects[name], *unit)
        records.append(record | {"source_offset": len(code), "build": name})
        code += body
    return records, code


def control(target):
    old = "pub fn trigger_dedup_32(v: &mut Vec<Rec32>) {\n    v.dedup_by(|later, kept| {\n        if later.key == kept.key {\n            std::mem::swap(later, kept);"
    new = "pub fn trigger_dedup_32(v: &mut Vec<Rec32>) {\n    v.dedup_by(|later, kept| {\n        if later.key == kept.key {"
    edit = ("main.rs", old, new)
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    actual = target.body(0x5b2d510)
    matches = [(obj.body(idx), name) for obj in objects["out"] for name, kind, idx, val, sz in obj.syms
               if kind == 2 and idx and val == 0 and name == "trigger_dedup_32"]
    check(len(matches) == 1 and matches[0][0] != actual, "source mutation control must differ")
    return dict(edit=list(edit), mutated_size=len(matches[0][0]), target_size=len(actual))


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    ctrl = control(target)
    result = dict(
        target_sha256=SHA,
        builds=BUILDS,
        source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
        **known,
        control=ctrl,
        records=records,
    )
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text + "\n")
        check((HERE / name).read_text() == text + "\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"] - r["start"] for r in records)
    print(f"PASS #115 consensus identity batch-30, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two fresh builds, source control differs")


if __name__ == "__main__":
    main()
