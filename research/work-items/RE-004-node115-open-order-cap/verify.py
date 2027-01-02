"""Rebuild the node #115 open-order caps 0x2a82220, 0x5495210, 0x5495680 and 0x2b91990 from Rust. No target execution."""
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
SOURCE = "src/node115-fees/src/open_order_cap.rs"
FLAGS = ["--crate-type=lib", "--edition=2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=on"]
ONCE = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
LOCATIONS = {
    0x648C4C0: (ONCE, 219, 20), 0x6476B48: (ONCE, 219, 20),
    0x64AA6C0: (ONCE, 219, 20),
    0x6493948: ("l1/src/qtys/impl_ntl.rs", 682, 1),
    0x6492E68: ("l1/src/scaled_vlm.rs", 16, 21),
    0x6483FE0: ("l1/src/raw_vlm.rs", 17, 21),
    0x644DA18: (ONCE, 219, 20),
}
SLOTS = {0x64E5AE8: 0x421A520, 0x64DF9F0: 0x5C87D50, 0x64E4EA8: 0x4524E40,
         0x64FDA80: 0x44E9F40, 0x64FD958: 0x3D25C00, 0x64E71A8: 0x64FD9B0,
         0x64E77D8: 0x64FD9F8}
PLT, PC32, GOT = 4, 2, 9
DATA = ".data.rel.ro."
REPORT = (GOT, "report_overflow", 0x64E4EA8, -4)
ONCE_CALL = (GOT, "Once4call", 0x64DF9F0, -4)


def lazy(symbol, lookup, value, flag, table, location):
    state = (PC32, symbol, value, flag - 4)
    word = (PC32, symbol, value, -4)
    return [(PLT, lookup[0], lookup[1], -4), state, word, word, state,
            (PC32, DATA, table, -4), (PC32, DATA, location, -4), ONCE_CALL]


OUTLINED = [
    (PLT, "open_row", 0x2A8A770, -4),
    (PC32, ".LCPI", 0x453B70, -4),
    (GOT, "is_privileged", 0x64E5AE8, -4),
    *lazy("EMPTY_PERP", ("perp_user", 0x4716BE0), 0x64FDA80, 120, 0x648C498, 0x648C4C0),
    (PC32, DATA, 0x6493948, -4), REPORT, (PC32, DATA, 0x6493948, -4), REPORT,
    *lazy("EMPTY_SPOT", ("spot_user", 0x4716CC0), 0x64FD958, 80, 0x6476B20, 0x6476B48),
    (PC32, DATA, 0x6492E68, -4), REPORT, (PC32, DATA, 0x6483FE0, -4), REPORT,
]
SPOT = (PC32, "EMPTY_SPOT", 0x64FD958, -4)
SPOT_STATE = (PC32, "EMPTY_SPOT", 0x64FD958, 76)
INLINED = [
    (PLT, "CountMap3get", 0x4EF4480, -4),
    (GOT, "COUNT_DEFAULT", 0x64E71A8, -4),
    (PC32, ".LCPI", 0x453B70, -4),
    (GOT, "is_privileged", 0x64E5AE8, -4),
    *lazy("EMPTY_PERP", ("perp_user", 0x4716BE0), 0x64FDA80, 120, 0x648C498, 0x648C4C0),
    (PC32, DATA, 0x6493948, -4), REPORT, (PC32, DATA, 0x6493948, -4), REPORT,
    (PLT, "spot_user", 0x4716CC0, -4), SPOT_STATE, SPOT,
    (PC32, DATA, 0x64AA698, -4), (PC32, DATA, 0x64AA6C0, -4), ONCE_CALL,
    SPOT, SPOT_STATE, (PC32, DATA, 0x6476B20, -4), (PC32, DATA, 0x6476B48, -4), ONCE_CALL,
    (PC32, DATA, 0x6492E68, -4), REPORT, (PC32, DATA, 0x6483FE0, -4), REPORT,
]
STAMP = (GOT, "STAMP_DEFAULT", 0x64E77D8, -4)
BUDGET = [
    (PLT, "open_row_extended", 0x2A8A600, -4),
    (PLT, "fold_extended", 0x2A8B0A0, -4),
    *lazy("EMPTY_PERP", ("perp_user", 0x4716BE0), 0x64FDA80, 120, 0x648C498, 0x648C4C0),
    (PC32, DATA, 0x6493948, -4), REPORT,
    (GOT, "memcmp", 0x64DFB50, -4),
    (PLT, "search", 0x24CA4F0, -4),
    STAMP, STAMP, STAMP,
    (PC32, DATA, 0x644D9F0, -4), (PC32, DATA, 0x644DA18, -4), ONCE_CALL,
    (PC32, DATA, 0x6492E68, -4), REPORT,
]
METHODS = [
    ("check_open_order_cap", 0x2A82220, 0x2A825B2, OUTLINED, (11, 13, 23, 25)),
    ("cap_compact", 0x5495210, 0x5495671, INLINED, (12, 14, 27, 29)),
    ("cap_extended", 0x5495680, 0x5495AE1, INLINED, (12, 14, 27, 29)),
    ("rate_budget", 0x2B91990, 0x2B91DA2, BUDGET, (10, 10, 20, 17)),
]


def sha(blob):
    return sha256(blob).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "cap.o"
        subprocess.run(["rustc", "+1.95.0", *FLAGS, SOURCE, "-o", path], cwd=ROOT, check=True)
        return path.read_bytes()


def extract(obj, method, start, end, bindings, sites):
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
    require(secs[idx]["name"] == section and value == 0 and length == len(body) == end - start,
            "compiled function extent")
    fields, pool = [], None
    rows = struct.iter_unpack("<QQq", data[".rela" + section])
    for (off, info, addend), (kind, label, base, expected) in zip(rows, bindings, strict=True):
        sym, _, dest, pos, _ = syms[info >> 32]
        if label == ".LCPI":
            require(syms[info >> 32][1] == 0 and secs[dest]["name"].startswith(".rodata.cst16"),
                    "constant pool relocation")
            pool = data[secs[dest]["name"]][pos:pos + 16]
        else:
            require(label in sym and pos == 0, "relocation symbol " + label)
        require(info & 0xffffffff == kind and addend == expected and body[off:off+4] == bytes(4),
                "unexpected relocation at " + hex(off))
        fields.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                           symbol_va=base, source_section_bytes=secs[dest]["size"]))
    a, b, c, d = sites
    require(fields[a]["symbol"] == fields[b]["symbol"] and
            len({fields[i]["symbol"] for i in (a, c, d)}) == 3, "overflow site grouping")
    return name, body, fields, pool


def validate(source, target, start, fields):
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    for field in fields:
        require(field.get("width", 4) == 4, "relocation field width must be 4")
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

    for slot, va in SLOTS.items():
        require(relative(slot) == va, "wrong dynamic pointer")
    (info,), = [(k,) for slot, k, _ in entries if slot == 0x64DFB50]
    require(info & 0xffffffff == 6, "memcmp slot is not GLOB_DAT")
    dynsym, = [s for s in secs if s["name"] == ".dynsym"]
    dynstr, = [s for s in secs if s["name"] == ".dynstr"]
    name_off = struct.unpack_from("<I", read(dynsym["address"] + 24 * (info >> 32), 4))[0]
    strings = read(dynstr["address"], dynstr["size"])
    require(strings[name_off:strings.index(0, name_off)] == b"memcmp", "memcmp import")
    for location, expected in LOCATIONS.items():
        length, line, col = struct.unpack("<QII", read(location + 8, 16))
        require((read(relative(location), length).decode(), line, col) == expected, "location")
    obj = build()
    require(obj == build(), "independent objects differ")
    records, rebuilt = [], b""
    for method, start, end, bindings, sites in METHODS:
        frame, = [f for f in frames if f["start"] == start]
        require(frame["end"] == end and frame["section"] == ".text", "FDE changed")
        target = read(start, end - start)
        name, body, fields, pool = extract(obj, method, start, end, bindings, sites)
        require(pool is None if bindings is BUDGET else pool == read(0x453B70, 16),
                "mask constant differs from 0x453b70")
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
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_body_sha256=sha(body),
                            mask_constant=pool.hex() if pool else None, relocations=fields, comparison=result,
                            mutations_rejected=len(target)))
        rebuilt += body
        print(method, hex(start), {k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_qualified")},
              len(fields), "relocations bound,", len(target), "one-bit corruptions rejected")
    report = dict(target_sha256=SHA, source=SOURCE, source_sha256=sha((ROOT / SOURCE).read_bytes()),
                  rustc_flags=FLAGS, relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  locations={hex(k): v for k, v in LOCATIONS.items()}, records=records)
    for filename, text in [("records.json", json.dumps(report, indent=2)), ("rebuilt.hex", rebuilt.hex())]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_text(text + "\n")
        require(path.read_text() == text + "\n", filename + " drift")
    print("RE-004 #115", SHA, "two identical objects,", len(records), "functions,", len(rebuilt), "bytes")


if __name__ == "__main__":
    main()
