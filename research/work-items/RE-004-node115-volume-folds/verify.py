"""Reproduce the four node #115 user volume folds. No target execution."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = "src/node115-fees/src/volume_fold.rs"
METHODS = [
    ("fold_compact", 0x2A8AE60, 0x2A8B095, 0x294BD18),
    ("fold_extended", 0x2A8B0A0, 0x2A8B2D5, 0x2B919DD),
    ("accumulate_extended", 0x56195A0, 0x5619837, 0x5AB8123),
    ("accumulate_compact", 0x561DBA0, 0x561DE37, 0x5AB7FB3),
]
ONCE = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
LOCATIONS = {
    0x648C4C0: (ONCE, 219, 20), 0x6476B48: (ONCE, 219, 20),
    0x64AA3C8: ("l1/src/qtys/impl_ntl.rs", 682, 1),
    0x6493948: ("l1/src/qtys/impl_ntl.rs", 682, 1),
    0x6492E68: ("l1/src/scaled_vlm.rs", 16, 21),
    0x6483FE0: ("l1/src/raw_vlm.rs", 17, 21),
}
# Symbol base and displacement are separate for the two LazyLock flag loads.
DATA = ".data.rel.ro."
REPORT = (9, "report_overflow", 0x64E4EA8, -4)
ONCE_CALL = (9, "Once4call", 0x64DF9F0, -4)


def lookup_bindings(symbol, lookup, lazy, flag, table, location):
    if flag < 4:
        raise ValueError('flag offset below field width')
    state = (2, symbol, lazy, flag - 4)
    value = (2, symbol, lazy, -4)
    return [(4, lookup[0], lookup[1], -4), state, value, value, state,
            (2, DATA, table, -4), (2, DATA, location, -4), ONCE_CALL]


BINDINGS = [
    *lookup_bindings("EMPTY_PERP", ("perp_user", 0x4716BE0), 0x64FDA80, 120, 0x648C498, 0x648C4C0),
    (2, DATA, 0x6493948, -4), REPORT, (2, DATA, 0x6493948, -4), REPORT,
    *lookup_bindings("EMPTY_SPOT", ("spot_user", 0x4716CC0), 0x64FD958, 80, 0x6476B20, 0x6476B48),
    (2, DATA, 0x6492E68, -4), REPORT, (2, DATA, 0x6483FE0, -4), REPORT,
]


def sha(blob):
    return sha256(blob).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "volume.o"
        subprocess.run(["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "--emit=obj",
                        "-Copt-level=3", "-Coverflow-checks=on", SOURCE, "-o", path],
                       cwd=ROOT, check=True)
        return path.read_bytes()


def extract(obj, method, size):
    require(struct.unpack_from("<HH", obj, 16) == (1, 62), "expected x86-64 ET_REL")
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    names = data[".strtab"]
    syms = []
    for n, info, _, idx, value, length in struct.iter_unpack("<IBBHQQ", data[".symtab"]):
        name = names[n:names.index(0, n)].decode()
        if info & 15 == 3:
            name = secs[idx]["name"]
        syms.append((name, info & 15, idx, value, length))
    (name, _, idx, value, length), = [s for s in syms if s[1] == 2 and method + "17h" in s[0]]
    section = ".text." + name
    body = data[section]
    require(secs[idx]["name"] == section and value == 0 and length == len(body) == size,
            "compiled function extent")
    fields = []
    rows = struct.iter_unpack("<QQq", data[".rela" + section])
    bindings = BINDINGS
    if method.startswith("accumulate"):
        bindings = bindings + [(2, DATA, 0x64AA3C8, -4), REPORT]
    for (off, info, addend), (kind, label, base, expected) in zip(rows, bindings, strict=True):
        sym, _, dest, pos, _ = syms[info >> 32]
        require(info & 0xffffffff == kind and label in sym and pos == 0 and addend == expected
                and body[off:off+4] == bytes(4), "unexpected relocation")
        fields.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                           symbol_va=base, source_section_bytes=secs[dest]["size"]))
    require(fields[8]["symbol"] == fields[10]["symbol"] and
            len({fields[i]["symbol"] for i in (8, 20, 22)}) == 3, "overflow site grouping")
    return name, body, fields


def validate(source, target, start, fields):
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    for field in fields:
        off = field["offset"]
        disp = struct.unpack_from("<i", target, off)[0]
        require(start + off + disp == field["symbol_va"] + field["addend"], "destination")
    return result


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "expected pinned #115")
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8
              and s["address"] <= va and va + length <= s["address"] + s["size"]]
        start = s["offset"] + va - s["address"]
        return image[start:start+length]

    _, frames, _ = fde_extents(image)
    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    entries = list(struct.iter_unpack("<QQq", read(rela["address"], rela["size"])))

    def relative(address):
        (kind, addend), = [(k, a) for slot, k, a in entries if slot == address]
        require(kind == 8, "expected relative relocation")
        return addend

    slots = {0x64DF9F0: 0x5C87D50, 0x64E4EA8: 0x4524E40, 0x64FDA80: 0x44E9F40,
             0x64FD958: 0x3D25C00, 0x648C4B0: 0x44DD1B0, 0x648C4B8: 0x44DB370,
             0x6476B38: 0x3CED300, 0x6476B40: 0x3C4C590}
    for slot, va in slots.items():
        require(relative(slot) == va, "wrong dynamic pointer")
    for location, expected in LOCATIONS.items():
        length, line, col = struct.unpack("<QII", read(location + 8, 16))
        require((read(relative(location), length).decode(), line, col) == expected, "location")
    obj = build()
    require(obj == build(), "independent objects differ")
    records, rebuilt = [], b""
    for method, start, end, caller in METHODS:
        frame, = [f for f in frames if f["start"] == start]
        require(frame["end"] == end and frame["section"] == ".text", "FDE changed")
        opcode, disp = struct.unpack("<Bi", read(caller, 5))
        require(opcode == 0xe8 and caller + 5 + disp == start, "caller")
        target = read(start, end-start)
        name, body, fields = extract(obj, method, end-start)
        result = validate(body, target, start, fields)
        for i in range(len(target)):
            changed = bytearray(target)
            changed[i] ^= 1
            try:
                validate(body, changed, start, fields)
            except ValueError:
                continue
            raise ValueError(f"{method} undetected change at +{i}")
        records.append(dict(method=method, symbol=name, start=start, end=end, fde=frame["fde"],
                            caller=caller, target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_body_sha256=sha(body),
                            relocations=fields, comparison=result, mutations_rejected=len(target)))
        rebuilt += body
        print(method, hex(start), result)
    report = dict(target_sha256=SHA, source_sha256=sha((ROOT / SOURCE).read_bytes()),
                  relative_slots=slots, locations=LOCATIONS, records=records)
    for filename, text in [("records.json", json.dumps(report, indent=2)), ("rebuilt.hex", rebuilt.hex())]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_text(text + "\n")
        require(path.read_text() == text + "\n", filename + " drift")
    print("RE-004 #115", SHA, "two identical objects,", len(rebuilt), "corruptions rejected")


if __name__ == "__main__":
    main()
