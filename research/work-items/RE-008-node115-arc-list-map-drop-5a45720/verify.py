"""RE-008 #3926. Rebuild the drop_in_place FDE 0x5a45720 (Option of an Arc plus a Vec-or-map enum) and compare whole #115 FDEs."""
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
DROP_SLOW_SLOT, SDALLOCX_SLOT = 0x64e5f80, 0x64df4a0
SLOTS = {
    DROP_SLOW_SLOT: 0x5a8baa0,
    SDALLOCX_SLOT: 0x635de30,
}
CALLERS = (0x5a642d5, 0x5a7057f)

FLAGS = [
    "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
    "-Cembed-bitcode=yes", "--out-dir=out",
]
BUILDS = {
    "out": [
        FLAGS + [
            "-Ccodegen-units=4", "-Clto=thin", "--crate-type=bin", "--crate-name=main",
            "-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs",
        ],
    ],
}

SLOW = ("arc_drop_slow", GOTPCREL, DROP_SLOW_SLOT)
FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX_SLOT)
MAP = ("drop_52489e0", PLT32, 0x52489e0)

ROLE = ("drop_in_place of Option<{Arc at +0, enum at +8: Vec<16-byte rows> (cap +8, ptr +0x10) or a map at +0x10 "
        "(niche 0x8000000000000000)}> (None: 0x8000000000000001 at +8)")
FUNCTIONS = [
    ("out", ROLE, r"^drop_5a45720$", 0x5a45720, 106, [SLOW, MAP, FREE]),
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
    for site in CALLERS:
        call = target.read(".text", site, 5)
        check(call[0] == 0xE8 and site + 5 + struct.unpack("<i", call[1:])[0] == 0x5a45720, f"caller {site:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()}, direct_callers=[hex(s) for s in CALLERS])


def rebuild(target, edit=None):
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    records, code = [], b""
    for name, *unit in FUNCTIONS:
        record, body = analyze(target, objects[name], *unit)
        records.append(record | {"source_offset": len(code), "build": name})
        code += body
    return records, code


def control(target):
    edit = ("main.rs", "List(Vec<[u64; 2]>, u64)", "List(Vec<[u64; 3]>, u64)")
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    actual = target.body(0x5a45720)
    matches = [(obj.body(idx), name) for obj in objects["out"] for name, kind, idx, val, sz in obj.syms
               if kind == 2 and idx and val == 0 and name == "drop_5a45720"]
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
    print(f"PASS #115 Arc + Vec-or-map drop 0x5a45720, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two fresh builds, source control differs")


if __name__ == "__main__":
    main()
