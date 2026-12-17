"""Reconstruct #115 format_escaped_str from the 1.0.151 probe and ELF references."""
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records
from byte_progress import compare

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGETS = (0x2f1e4f0, 0x5bdad70)
PROBE = ROOT / "work/target-deps/reader-refs-151/release/location-probe"


def digest(data):
    return sha256(data).hexdigest()


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


class Elf:
    def __init__(self, data):
        self.data = data
        self.secs = {s["name"]: s for s in sections(data)}

    def contains(self, key, addr, size):
        s = self.secs[key]
        return 0 <= addr - s["address"] <= s["size"] - size

    def read(self, key, addr=None, size=None):
        s = self.secs[key]
        if addr is None:
            addr, size = s["address"], s["size"]
        require(self.contains(key, addr, size), key)
        p = addr - s["address"] + s["offset"]
        return self.data[p:p+size]

    def symbols(self, table, names):
        strings = self.read(names)
        for pos, _, _, _, addr, size in struct.iter_unpack("<IBBHQQ", self.read(table)):
            yield strings[pos:strings.index(0, pos)].decode(), addr, size

    def relas(self, key):
        return struct.iter_unpack("<QQq", self.read(key))


def extract():
    elf = Elf(PROBE.read_bytes())
    symbols = list(elf.symbols(".symtab", ".strtab"))
    relas = list(elf.relas(".rela.text"))

    def function(addr, n):
        fields = []
        for p, info, add in relas:
            if addr <= p < addr+n:
                name, va, length = symbols[info >> 32]
                k = info & 0xffffffff
                require(k in (4, 9) and add == -4, "unexpected reference")
                fields.append(dict(offset=p-addr, kind=k, addend=add, symbol=name, va=va, size=length))
        return dict(start=addr, body=elf.read(".text", addr, n).hex(),
                    fields=sorted(fields, key=lambda x: x["offset"]))

    candidates = sorted((a, n, s) for s, a, n in symbols
                        if s.startswith("_ZN10serde_json3ser18format_escaped_str17h") and n == 624)
    require(len(candidates) == 2, "expected two compiler variants")
    a, n, name = candidates[0]
    source = function(a, n)
    by_name = {r["symbol"]: r for r in source["fields"]}
    tables = {}
    helpers = []
    for key, r in by_name.items():
        if "6ESCAPE17h" in key or "10HEX_DIGITS17h" in key:
            tables[key] = elf.read(".rodata", r["va"], r["size"]).hex()
        elif "21do_reserve_and_handle17h" in key:
            helpers.append(function(r["va"], r["size"]))
        else:
            require(key == "memcpy", "unknown symbol")
    helper, = helpers
    return dict(elf_sha256=digest(elf.data), symbol=name, source=source, tables=tables, helper=helper)


def references(elf, source):
    tables = source["tables"]
    esc, = [name for name in tables if "6ESCAPE17h" in name]
    hexd, = [name for name in tables if "10HEX_DIGITS17h" in name]
    needle = bytes.fromhex(tables[esc] + tables[hexd])
    ro = elf.read(".rodata")
    require(len(needle) == 272 and ro.count(needle) == 1, "escape table pair")
    address = elf.secs[".rodata"]["address"] + ro.index(needle)
    symbols = list(elf.symbols(".dynsym", ".dynstr"))
    slots = {}
    for p, info, add in elf.relas(".rela.dyn"):
        if not elf.contains(".got", p, 8):
            continue
        if info == 8 and add in (address, address + 256):
            key = esc if add == address else hexd
        elif info & 0xffffffff == 6 and symbols[info >> 32][0] == "memcpy" and add == 0:
            key = "memcpy"
        else:
            continue
        require(key not in slots, "ambiguous GOT")
        slots[key] = p
    require(len(slots) == 3, "missing GOT")
    return address, slots


def fields(function):
    return [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
            for r in function["fields"]]


def plan(elf, frames, source):
    # Consult only data, unwind metadata and distinct helper extents here.
    table, slots = references(elf, source)
    helper = source["helper"]
    body = bytes.fromhex(helper["body"])
    plans = {}
    for start in TARGETS:
        require(frames[start]["end"] == start + 624, "extent")
        matches = []
        for x, f in frames.items():
            if abs(x-start) >= 4096 or f["end"] - x != len(body) or x in TARGETS:
                continue
            if compare(body, elf.read(".text", x, len(body)), fields(helper))["relocation_qualified"]:
                matches.append(x)
        require(len(matches) == 1, "ambiguous reserve helper")
        refs = []
        for r in source["source"]["fields"]:
            if r["kind"] == 4:
                require("21do_reserve_and_handle17h" in r["symbol"], "unexpected callee")
                refs.append(matches[0])
            else:
                refs.append(slots[r["symbol"]])
        plans[start] = refs
    return table, slots, plans


def replay(source):
    elf = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    require(digest(elf.data) == NODE, "node digest")
    frames = {f["start"]: f for f in eh_frame_records(elf.data)[1]}
    table, slots, plans = plan(elf, frames, source)
    original = bytes.fromhex(source["source"]["body"])
    mask = fields(source["source"])
    require(len(mask) == 13 and len(original) == 624, "source shape")
    output, records = bytearray(), []
    for start, destinations in plans.items():
        placed = bytearray(original)
        for ref, addr in zip(mask, destinations, strict=True):
            p = ref["offset"]
            struct.pack_into("<i", placed, p, addr + ref["addend"] - (start+p))
        target = elf.read(".text", start, len(original))
        before = compare(original, target, mask)
        require(before["relocation_qualified"], "unrelated mismatch")
        require(placed == target, "placement mismatch")
        for ref in mask:
            shifted = placed.copy()
            p = ref["offset"]
            shifted[p] = (shifted[p] + 8) % 256
            require(not compare(shifted, target, [])["relocation_qualified"], "shift survived")
        records.append(dict(start=start, end=start+len(placed), fde=frames[start]["fde"],
                            target_body_sha256=digest(target), source_offset=len(output),
                            source_body_sha256=digest(placed), before=before, destinations=destinations,
                            after=compare(placed, target, [])))
        output.extend(placed)
    return bytes(output), dict(target_sha256=NODE, escape_va=table, got=slots, records=records)


if __name__ == "__main__":
    path = HERE / "compiler.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(json.dumps(extract(), indent=2) + "\n")
    source = json.loads(path.read_bytes())
    code, report = replay(source)
    if sys.argv[1:] == ["--built"]:
        require(replay(extract())[0] == code, "new source differs")
    for name, blob in (("placed.bin", code), ("comparison.json", (json.dumps(report, indent=2)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)
        print(digest(blob), name)
    for r in report["records"]:
        print(hex(r["start"]), r["before"]["raw_equal_bytes"], "->", r["after"]["raw_equal_bytes"],
              "raw equal, 13 shifted bytes rejected")
