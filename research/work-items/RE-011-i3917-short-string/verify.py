"""Rebuild the node 115 name key function and compare it and the objects it names, with every field checked."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, load_registry, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-Csave-temps", "-Cllvm-args=-import-instr-limit=100",
         "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
KEY, REC = 0x1546AA0, 0x15472B0
ROLE = "4base12short_string12short_string17h"
PC32, PLT, GOT, ABS = 2, 4, 9, 1
# Symbol fragment -> address in the node. Reviewed in the target disassembly.
LONG, SHIM_TABLE, LAZY_AT, UNWRAP_AT = 0x64F00B0, 0x63FDAA8, 0x63FDAD0, 0x63FDC50
CALLS = {"adapters..map..Map": 0x155CED0, "do_reserve_and_handle": 0x14CAC50, "_Unwind_Resume": 0x63F0A50}
HASHES = {0x156B770, 0x156B8D0}  # Of &str and of String.
SLOTS = {
    "bcmp": (0x64DF9F8, "bcmp"), "memcpy": (0x64DF508, "memcpy"),
    "_rjem_malloc": (0x64DF480, 0x6355830), "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "5futexNtB5_4Once4call": (0x64DF9F0, 0x5C87D50), "13unwrap_failed": (0x64DF830, 0x1680C10),
    "16panic_in_cleanup": (0x64DF4C0, 0x1680CAB), "7raw_vec12handle_error": (0x64DF498, 0x141E264),
    "16lock_shared_slow": (0x64E0FD8, 0x5BB1A60), "18unlock_shared_slow": (0x64E0FE8, 0x5BB2110),
    "19lock_exclusive_slow": (0x64E0FF0, 0x5BB2440), "21unlock_exclusive_slow": (0x64E1000, 0x5BB35F0),
    "8pack_rec17h": (0x64E0FE0, REC), "14reserve_rehash": (0x64E0FF8, 0x1557260),
}
FIELDS = 79
# Functions behind the pointer slots of the static and of the closure table.
POINTERS = {"FnOnce9call_once17h": 0x154D2A0, "vtable.shim": 0x154CFE0, "15call_once_force": 0x1543EA0}


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


class Object:
    """One compiled ELF object: named sections with their fields."""

    def __init__(self, raw):
        self.sections, self.data = sections(raw), tables(raw)
        self.symbols = list(struct.iter_unpack("<IBBHQQ", self.data[".symtab"]))

    def name(self, index):
        at, _, _, sec, value, _ = self.symbols[index]
        text = self.data[".strtab"]
        require(value == 0, "nonzero symbol offset")
        found = text[at:text.index(b"\0", at)].decode()
        return found or self.sections[sec]["name"], self.sections[sec]["name"] if 0 < sec < 0xFF00 else None

    def fields(self, section):
        rows = struct.iter_unpack("<QQq", self.data.get(".rela" + section, b""))
        return sorted((off, info & 0xFFFFFFFF, add, *self.name(info >> 32)) for off, info, add in rows)


def build(tmp):
    env = dict(os.environ, CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--bin", "short-string", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    found = []
    for path in sorted((tmp / "release/deps").glob("short_string-*.base-*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        obj = Object(raw)
        for i, (_, info, _, sec, _, _) in enumerate(obj.symbols):
            if info & 15 == 2 and sec:
                name, section = obj.name(i)
                if ROLE in name:
                    require(section == ".text." + name, "function symbol inside a section")
                    found.append((name, section, obj))
    (name, section, obj), = found
    objects = {}
    for _, kind, _, symbol, named in obj.fields(section):
        if named and named.startswith(".data"):
            objects[named] = (obj.data[named], [(o, k, a, s, obj.data.get(n) if n else None)
                                                for o, k, a, s, n in obj.fields(named)])
    return name, obj.data[section], obj.fields(section), objects


class Node:
    def __init__(self, raw):
        self.raw, self.sections = raw, sections(raw)
        data = tables(raw)
        rows = list(struct.iter_unpack("<QQq", data[".rela.dyn"])) + list(
            struct.iter_unpack("<QQq", data.get(".rela.plt", b"")))
        self.relative = {va: add for va, info, add in rows if info & 0xFFFFFFFF == 8}
        symbols = list(struct.iter_unpack("<IBBHQQ", data[".dynsym"]))
        text = data[".dynstr"]
        self.imports = {va: text[symbols[info >> 32][0]:].split(b"\0", 1)[0].decode()
                        for va, info, _ in rows if info >> 32}

    def read(self, va, size):
        sec, = [s for s in self.sections if s["address"] <= va and va + size <= s["address"] + s["size"]
                and s["address"] and s["name"] != ".tbss"]
        return self.raw[sec["offset"] + va - sec["address"]:][:size]


def expected(kind, symbol, constants):
    """The addresses that a field with this symbol may lead to."""
    if kind == GOT:
        return {slot for part, (slot, _) in SLOTS.items() if symbol == part or part in symbol and len(part) > 8}
    if kind == PLT:
        if "BuildHasher8hash_one" in symbol:
            return HASHES
        return {at for part, at in CALLS.items() if part in symbol}
    return {constants[symbol]}


def validate(code, body, rows, constants):
    require(len(code) == len(body), "extent")
    require(len(rows) == FIELDS, "missing or extra field")
    places = {}
    for row in rows:
        off, kind, symbol = row["offset"], row["kind"], row["symbol"]
        require(body[off:off+4] == bytes(4), "placed operand")
        at = KEY + off + struct.unpack_from("<i", code, off)[0] - row["addend"]
        require(at == row["symbol_address"] and at in expected(kind, symbol, constants), "wrong destination")
        require(places.setdefault(symbol, at) == at, "one symbol for two addresses")
        if kind == PLT:
            require(body[off-1] == code[off-1] == 0xE8, "expected direct call")
    require(len(set(places.values())) == len(places), "two symbols for one address")
    result = compare(body, code, rows)
    require(result["relocation_qualified"], "instruction mismatch")
    return result


def rejected(*args):
    try:
        validate(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def check_objects(node, objects, constants):
    """The static and the three constants, whole, with their pointer slots."""
    records, bodies = [], b""
    for symbol, at in sorted(constants.items(), key=lambda item: item[1]):
        body, fields = objects[symbol]
        require(node.read(at, len(body)) == body, f"object {at:#x}")
        slots = []
        for off, kind, addend, name, text in fields:
            require(kind == ABS and body[off:off+8] == bytes(8), "pointer slot")
            target = node.relative[at + off]
            if name.startswith(".rodata"):  # A file name, ended by a zero byte.
                line = text[addend:text.index(b"\0", addend) + 1]
                require(node.read(target, len(line)) == line, "file name")
            else:
                known = {at for part, at in POINTERS.items() if part in name}
                require(addend == 0 and known == {target}, "pointer slot")
            slots.append(dict(offset=off, width=8, kind=8, addend=target, symbol=name))
        require({at + s["offset"] for s in slots} ==
                {va for va in node.relative if at <= va < at + len(body)}, "slot set")
        for i in range(len(body)):
            require(node.read(at, len(body)) != body[:i] + bytes([body[i] ^ 1]) + body[i+1:], "object flip")
        records.append(dict(address=at, size=len(body), symbol=symbol, source_offset=len(bodies),
                            sha256=digest(body), relocations=slots))
        bodies += body
    return records, bodies


def audit(raw, built):
    node = Node(raw)
    end = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}[KEY]
    name, body, fields, objects = built
    code = node.read(KEY, end - KEY)
    constants, rows = {}, []
    for off, kind, addend, symbol, _ in fields:
        require(kind in (PC32, PLT, GOT), "RELA type")
        at = KEY + off + struct.unpack_from("<i", code, off)[0] - addend
        if kind == PC32:
            require(constants.setdefault(symbol, at) == at, "one constant at two addresses")
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=symbol, symbol_address=at))
    require(set(constants.values()) == {LONG, SHIM_TABLE, LAZY_AT, UNWRAP_AT}, "constants")
    for slot, value in SLOTS.values():
        found = node.imports.get(slot) if isinstance(value, str) else node.relative.get(slot)
        require(found == value, f"GOT slot {slot:#x}")
    result = validate(code, body, rows, constants)
    for i, row in enumerate(rows):
        rejected(code, body, rows[:i] + rows[i+1:], constants)
        shifted = bytearray(code)
        struct.pack_into("<i", shifted, row["offset"], struct.unpack_from("<i", code, row["offset"])[0] + 8)
        rejected(shifted, body, rows, constants)
    for i in range(len(body)):
        rejected(code, body[:i] + bytes([body[i] ^ 1]) + body[i+1:], rows, constants)
    rejected(code, body[:-1], rows, constants)
    records, more = check_objects(node, objects, constants)
    record = dict(start=KEY, end=end, symbol=name, source_offset=0, source_body_sha256=digest(body),
                  target_sha256=digest(code), relocations=rows, comparison=result)
    return body, more, dict(sha256=SHA, flags=FLAGS, records=[record], objects=records)


def registry_check(report, before):
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    starts = {w["start"] for w in windows}
    callees = HASHES | {v for _, v in SLOTS.values() if isinstance(v, int)} | set(CALLS.values()) - {0x63F0A50}
    require(callees <= starts, "callee without a window")
    rec, = report["records"]
    hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
    if before:
        require(not hits, "already covered")
    else:
        w, = hits
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], "foundation"), "overlap")
        require(w["source"]["body_sha256"] == rec["source_body_sha256"]
                and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop symbol and constant hashes, which depend on the checkout path."""
    text = re.sub(r"anon\.[0-9a-f]{32}\.(\d+)(\.llvm\.\d+)?", r"anon.<path-hash>.\1", text)
    text = re.sub(r"\.llvm\.\d+", ".llvm.<path-hash>", text)
    return re.sub(r"17h[0-9a-f]{16}E", "17h<path-hash>E", text).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--before", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact digest")
    print(HERE.name, "node115", SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as a, tempfile.TemporaryDirectory(dir=ROOT / "work") as b:
        with ThreadPoolExecutor(2) as pool:
            first, second = pool.map(build, (Path(a), Path(b)))
    require(first == second, "two clean builds disagree")
    body, objects, report = audit(raw, first)
    report["compiler"] = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    registry_check(report, args.before)
    for path, content in [(HERE / "bodies.bin", body), (HERE / "objects.bin", objects),
                          (HERE / "records.json", stable(json.dumps(report, indent=1) + "\n"))]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print(report["compiler"], "two clean offline locked builds agree")
    for r in report["records"]:
        c, n = r["comparison"], len(r["relocations"])
        print(hex(r["start"]), f"{c['raw_equal_bytes']}/{c['bytes']} raw",
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"rejected {c['bytes']} flips, {n} omissions, {n} redirects, 1 truncation")
    for o in report["objects"]:
        print(hex(o["address"]), f"{o['size']} bytes equal, {len(o['relocations'])} pointer slots")


if __name__ == "__main__":
    main()
