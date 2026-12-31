"""Resolve a borrowed tuple formatter from the 24-byte list and its two field formatters."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare
from unwind_compare_115 import Object, SHA256, load_target, require, same_code

ROOT = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
ADDRESS = PACKETS / "RE-001-node115-l1shared-high-subbuilder/address.rs"
BASE = PACKETS / "RE-006-node115-transport-4of4-dec24-raw-equal-wave8/harness/base.rs"
START, LENGTH = 0x57D1630, 521
PARENT = 0x5B3E880
# The five punctuation anchors in RE-006-node115-csigner-pair-debug/context.py.
PUNCTUATION = {b"(": 0x46e7c4, b", ": 0x46e7bb, b"(\n": 0x46e7c5,
               b",\n": 0x46e7c2, b")": 0x46e84d}
ROLES = {91: "(", 139: "display", 151: "format", 168: "write", 179: ", ", 211: "ip",
         231: "(\n", 308: "display", 320: "padding", 327: "format", 349: "write",
         364: ",\n", 380: "write_str", 447: "ip", 472: ",\n", 502: ")"}
# Targets from prior full-body comparisons. Check the rebuilt definitions below.
HELPERS = {"ip": (0x5a2d200, "6NodeIp"), "display": (0x150d0c0, "7Display3fmt"),
           "write": (0x1680500, "3fmt5write"), "write_str": (0x1686bd0, "9write_str")}


def compile_probe():
    args = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0"]
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        for file in (ADDRESS, BASE):
            subprocess.run(args + ["-Clinker-plugin-lto", "--crate-type=rlib", str(file),
                                   "--out-dir", tmp], check=True)
        subprocess.run(args + ["-Ccodegen-units=4", "--crate-type=cdylib", "-Csave-temps", "-Clto=thin",
                               "-Clinker=/usr/bin/true", "--extern", f"address={tmp}/libaddress.rlib",
                               "--extern", f"base={tmp}/libbase.rlib", str(ROOT / "pair.rs"),
                               "--out-dir", tmp], check=True)
        objects = [Object(p.read_bytes()) for p in sorted(path.glob("pair.*.o"))
                   if p.name.startswith(("pair.pair.", "pair.address.", "pair.base.", "pair.core-"))]
    definitions = {}
    for obj in objects:
        for index, (_, _, sec, offset, n) in enumerate(obj.syms):
            if sec and n:
                definitions.setdefault(obj.symbol(index), []).append((obj, sec, offset, n))
    (symbol, parts), = [(name, parts) for name, parts in definitions.items()
                        if "3fmtRT" in name and "9Validator" in name and "6NodeIp" in name]
    (obj, sec, offset, n), = parts
    require(offset == 0 and n == LENGTH, "tuple symbol")
    code, fields = obj.body(sec, offset, n)
    require(fields == tuple((p, 4) for p in ROLES), "tuple fields")
    frame = obj.frame(sec, offset)
    require(frame["personality"] is None and frame["lsda"] is None, "unwind")
    result = dict(symbol=symbol, code=code.hex(), cie=frame["cie"].hex(), cfa=frame["cfa"].hex(),
                  roles={}, operands={}, sources={p.name: sha256(p.read_bytes()).hexdigest()
                                                  for p in (ADDRESS, BASE, ROOT/"pair.rs")})
    for p, role in ROLES.items():
        kind, index, add = obj.relocations(sec)[p]
        name = obj.symbol(index)
        result["operands"][str(p)] = [kind, name, add]
        (other, s, start, count), = definitions[name]
        data = other.section(s)[start:start+count]
        definition = dict(name=name, data=data.hex())
        if role in HELPERS:
            _, rel = other.body(s, start, count)
            definition["fields"] = [list(x) for x in rel]
            definition["unwind"] = {k: other.frame(s, start)[k].hex() for k in ("cie", "cfa")}
        if role == "padding":
            definition["methods"] = [[a-start, t, other.symbol(ix), ad]
                                     for a, (t, ix, ad) in sorted(other.relocations(s).items())]
        require(result["roles"].setdefault(role, definition) == definition, "shared role")
    return result


def extract(image, section, address, n):
    s = image.secs[section]
    k = address - s["address"]
    require(0 <= k <= s["size"] - n, "section")
    return image.data[s["offset"]+k:s["offset"]+k+n]


def check_list(image):
    require(image.fdes[PARENT]["end"] == PARENT+205, "parent extent")
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    stream = {a: (op, value) for a, _, op, value in engine.disasm_lite(image.body(PARENT, 205), PARENT)}
    for pc, expected in [(0x5b3e8d1, ("lea", "rbx, [rip + 0x963098]")),
                         (0x5b3e8f0, ("mov", "qword ptr [rsp + 0x10], r12")),
                         (0x5b3e8f5, ("add", "r12, 0x18")), (0x5b3e8ff, ("mov", "rdx, rbx")),
                         (0x5b3e902, ("call", "rbp")), (0x5b3e904, ("add", "r13, -0x18"))]:
        require(stream[pc] == expected, "list")
    table = 0x5b3e8d8 + 0x963098
    require(extract(image, ".data.rel.ro", table, 24) == struct.pack("<QQQ", 0, 8, 8)
            and image.slots.get(table+24) == hex(START), "list method")


def resolve(image, role, definition):
    raw = bytes.fromhex(definition["data"])
    if role in HELPERS:
        va, label = HELPERS[role]
        require(label in definition["name"] and image.fdes[va]["end"] == va + len(raw), "helper")
        require(same_code(raw, definition["fields"], image.body(va, len(raw))), "helper bytes")
        for key in ("cie", "cfa"):
            src = bytes.fromhex(definition["unwind"][key])
            dst = image.frame(va)[key]
            require(src.rstrip(b"\0") == dst.rstrip(b"\0"), "helper unwind")
        if role == "ip":
            require(image.slots[0x64a1668] == hex(va), "IP reference")
            return va
        got = image.secs[".got"]
        slot, = [k for k, v in image.slots.items() if v == hex(va)
                 and got["address"] <= k < got["address"] + got["size"]]
        return slot
    if role == "padding":
        (at, t, name, ad), *rest = definition["methods"]
        require((at, t, ad) == (24, 1, 0) and "9write_str" in name, "padding method")
        require([(a, t, token in name, add) for (a, t, name, add), token in
                 zip(rest, ("10write_char", "9write_fmt"), strict=True)] ==
                [(32, 1, True, 0), (40, 1, True, 0)], "padding methods")
        base = 0x64078f8
        require(len(raw) == 48 and extract(image, ".data.rel.ro", base, len(raw)) == raw, "padding data")
        require([image.slots[base+k] for k in (24, 32, 40)] == ["0x1686bd0", "0x1686b70", "0x168aa10"],
                "padding methods")
        return base
    if role == "format":
        require(raw == b"\x0aValidator(\xc0\x01)\x00", "format template")
        ro = image.secs[".rodata"]
        pool = extract(image, ".rodata", ro["address"], ro["size"])
        require(pool.count(raw) == 1, "format multiplicity")
        return ro["address"] + pool.index(raw)
    addr = PUNCTUATION[role.encode()]
    require(raw == role.encode() == extract(image, ".rodata", addr, len(raw)), "delimiter")
    return addr


def verify(image, obj):
    check_list(image)
    destinations = {k: resolve(image, k, v) for k, v in obj["roles"].items()}
    raw = bytes.fromhex(obj["code"])
    require(len(raw) == LENGTH and image.fdes[START]["end"] == START + LENGTH, "extent")
    linked = bytearray(raw)
    log = [f"node #115 {SHA256}", f"{START:#x}..{START+LENGTH:#x} FDE {image.fdes[START]['fde']:#x}"]
    require(set(obj["operands"]) == set(map(str, ROLES)), "field set")
    for pos, role in ROLES.items():
        kind = 4 if role == "ip" else 9 if role in HELPERS else 2
        require(obj["operands"][str(pos)] == [kind, obj["roles"][role]["name"], -4], "binding")
        require(linked[pos:pos+4] == bytes(4), "placeholder")
        struct.pack_into("<i", linked, pos, destinations[role]-START-pos-4)
        log.append(f"+{pos} type {kind} {role!r} {destinations[role]:#x} {linked[pos:pos+4].hex()}")
    dst = image.body(START, LENGTH)
    frame = image.frame(START)
    require(frame["lsda"] is None and frame["personality"] is None, "unwind")
    for k in ("cie", "cfa"):
        require(bytes.fromhex(obj[k]) == frame[k], k)
    require(compare(linked, dst, [])["raw_equal"], "placed body")
    for k in range(LENGTH):
        bad = linked.copy()
        bad[k] ^= 1
        require(not compare(bad, dst, [])["raw_equal"], "mutation")
    log.append(f"original {sha256(raw).hexdigest()} raw equal {sum(a == b for a,b in zip(raw, dst))}")
    log.append(f"placed {sha256(linked).hexdigest()} equal 521/521 with no masks")
    log.append("CIE and CFA identical. Rejected 521 one-bit changes.")
    return bytes(linked), "\n".join(log)+"\n"


if __name__ == "__main__":
    target = load_target()
    obj = compile_probe()
    body, log = verify(target, obj)
    for file, data in [("object.json", (json.dumps(obj, indent=2, sort_keys=True)+"\n").encode()),
                       ("placed.bin", body), ("offline.log", log.encode())]:
        if sys.argv[1:] == ["--write"]:
            (ROOT/file).write_bytes(data)
        else:
            require((ROOT/file).read_bytes() == data, file)
    print(log, end="", flush=True)
