"""Resolve the central HIP-3 deployment operands without the linked handler."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "research/work-items/RE-010-i3924-ad23-hipdeploy"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, END = 0x29467e0, 0x2947ff0


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(body):
    return sha256(body).hexdigest()


def inputs():
    # No accepted/rejected edge records, addresses, target bytes or target helper map.
    build = json.loads((SRC / "records.json").read_bytes())["record"]["build"]
    raw = (SRC / "bodies.bin").read_bytes()
    require(len(raw) == END-START and raw == bytes.fromhex(build["body"]), "object")
    return raw, build


def relative(data, base, pos):
    return base + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def table_address(image, build):
    sec = image.secs[".rodata"]
    ro = memoryview(image.data)[sec["offset"]:sec["offset"]+sec["size"]]
    fields = build["table_relocations"]
    require(len(fields) == 25 and bytes.fromhex(build["table"]) == bytes(100), "table size")
    targets = []
    for i, field in enumerate(fields):
        require((field["offset"], field["width"], field["kind"], field["symbol"]) ==
                (4*i, 4, 2, ".text.deploy"), "table field")
        targets.append(START + field["addend"] - 4*i)
    matches = []
    first = targets[0] - sec["address"]
    for i, (disp,) in enumerate(struct.iter_unpack("<i", ro[:len(ro)//4*4])):
        if disp != first - 4*i or 4*i + 100 > len(ro):
            continue
        base = sec["address"]+4*i
        if all(base+x == y for x, y in zip(struct.unpack_from("<25i", ro, 4*i), targets)):
            matches.append(base)
    require(len(matches) == 1, "jump tables")
    return matches[0]


def external(image, build):
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    def lookup(section, kind, name):
        s = image.secs[section]
        entries = image.data[s["offset"]:s["offset"]+s["size"]]
        pair, = [(i, p) for i, (p, info, a) in enumerate(struct.iter_unpack("<QQq", entries))
                 if info & 0xffffffff == kind and not a and symbols[info >> 32][0] == name]
        return pair

    index, slot = lookup(".rela.plt", 7, "_Unwind_Resume")
    plt = image.secs[".plt"]
    resume = plt["address"] + (index+1)*16
    off = image._offset(".plt", resume)
    entry = image.data[off:off+6]
    require(entry[:2] == b"\xff\x25" and relative(entry, resume, 2) == slot, "unwind stub")
    result = {"_Unwind_Resume": resume, "memcpy": lookup(".rela.dyn", 6, "memcpy")[1]}
    rows = [w for shard in ("dep-native-libraries-02", "dep-rust-alloc-01", "dep-rust-core-01")
            for w in json.loads((ROOT / f"research/byte-windows/{shard}.json").read_bytes())["windows"]
            if w["target"] == "node115"]
    names = {r["symbol"] for r in build["relocations"] if r["kind"] == 9}
    for name in sorted(names-{"raw_error", "memcpy"}):
        row, = [w for w in rows if w["label"].endswith(" " + name)]
        addr = row["start"]
        require(addr != START and image.fdes[addr]["end"] == row["end"] and
                digest(image.body(addr, row["end"]-addr)) ==
                row["source"]["body_sha256"] == row["target_body_sha256"], "callee identity")
        result[name], = [p for p, label in image.slots.items() if label == hex(addr)]
    result["raw_error"], = [result[n] for n in names if "12handle_error" in n]
    return result


def match_helper(body, helper):
    raw = bytes.fromhex(helper["body"])
    mask = {r["offset"]+i for r in helper["relocations"] for i in range(4)}
    return len(body) == len(raw) and all(x == y or i in mask for i, (x, y) in enumerate(zip(body, raw)))


class Census:
    def __init__(self, image):
        sec = image.secs[".text"]
        self.base = sec["address"]
        off = image._offset(".text", START)
        self.text = bytearray(image.data[sec["offset"]:off])
        self.text += bytes(END-START)
        self.text += image.data[off+END-START:sec["offset"]+sec["size"]]
        self.frames = image.fdes
        used = set()
        for m in re.compile(b"[\\xe8\\xe9]").finditer(self.text, 0, len(self.text)-4):
            dest = relative(self.text, self.base, m.end())
            if dest in self.frames:
                used.add(dest)
        self.unused = defaultdict(list)
        for start, row in self.frames.items():
            if start not in used and (row["end"] <= START or start >= END):
                self.unused[row["end"]-start].append(start)

    def body(self, addr):
        end = self.frames[addr]["end"]
        require(end <= START or addr >= END, "withheld handler")
        return self.text[addr-self.base:end-self.base]

    def peer(self, *sites):
        targets = set()
        for addr, off in sites:
            body = self.body(addr)
            require(body[off-1] in (0xe8, 0xe9), "peer opcode")
            targets.add(relative(body, addr, off))
        require(len(targets) == 1 and targets <= self.frames.keys(), "peer agreement")
        return targets.pop()

    def unique(self, size, test):
        candidates = [a for a in self.unused[size] if test(a, self.body(a))]
        require(len(candidates) == 1, "ambiguous extent " + str(size))
        return candidates[0]


def private_calls(census, build, slots):
    roles = {}
    def bind(tag, addr):
        name, = [n for n in build["helpers"] if tag in n]
        require(name not in roles, "repeated helper")
        roles[name] = addr

    def match(tag):
        helper, = [obj for n, obj in build["helpers"].items() if tag in n]
        addr = census.unique(len(bytes.fromhex(helper["body"])), lambda _, b: match_helper(b, helper))
        bind(tag, addr)

    bind("3hip7account", census.peer((0x22e56a0, 752), (0x23989e0, 221)))
    bind("3hip8dispatch", census.unique(23689, lambda a, b: True))
    bind("6StringB17_", census.peer((0x2337c00, 621), (0x2c59960, 267)))
    # Distinguish the four unreferenced tree clone shims by the child array
    # displacement in the subtree implementation that each calls.
    tree = next(v for k, v in build["helpers"].items() if "6StringB17_" in k)
    branches = {}
    for addr in census.unused[69]:
        if not match_helper(census.body(addr), tree):
            continue
        nested = census.body(census.peer((addr, 27)))
        captures = re.findall(b"[\\x48\\x49]\\x8b[\\xb5\\xb6](....)", nested[:52], re.DOTALL)
        disp, = [struct.unpack("<I", x)[0] for x in captures]
        require(disp not in branches, "subtree collision")
        branches[disp] = addr
    require(set(branches) == {0x120, 0x140, 0x1c8, 0x278}, "tree census")
    for tag, disp in (("10MarginModeENt", 0x120), ("6StringmENt", 0x140),
                      ("6StringyENt", 0x1c8), ("3FeeENt", 0x278)):
        bind(tag, branches[disp])

    price = census.peer((0x2949800, 68), (0x2ced300, 68))
    bind("6StringB13_", price)
    bind("6StringmEENt", census.peer((0x2949940, 68), (0x2ced440, 68)))
    match("10MarginModeEENt")
    match("3FeeEENt")
    bind("6StringyEENt", census.unique(1064, lambda a, b: struct.pack("<Q", (2**63-1)//40) in b[:60]))
    bind("3VecINtCs", census.unique(353, lambda a, b: b[85] == 0xe8 and relative(b, a, 86) == price))
    bind("3VecNtNtB7_6string", census.peer((0x2935220, 241)))

    def copy(size, marker, pos, second):
        return census.unique(size, lambda a, b: marker in b[:40] and b[pos-2:pos] == b"\xff\x15"
                             and relative(b, a, pos) == slots["_rjem_malloc"]
                             and relative(b, a, second) == slots["memcpy"])
    bind("3VecmE", copy(126, bytes.fromhex("4e8d34a500000000"), 37, 64))
    bind("3hip6Cancel", copy(125, bytes.fromhex("49c1e604"), 36, 63))
    bind("3hip5Order", census.unique(175, lambda a, b: bytes.fromhex("4d6bf738") in b[:40]))
    bind("3hip10SubBuilder", census.peer((0x23ce3e0, 6500), (0x23d0600, 6382)))
    bind("3hip8Register", census.peer((0x29329b0, 421)))
    bind("3hip6RecordINtBJ_3Map", census.peer((0x29329b0, 104)))
    match("3hip6RecordINtNt")
    require(roles.keys() == build["helpers"].keys(), "helper census")
    return roles


def predict(image, raw, build):
    census = Census(image)
    slots = external(image, build)
    slots[".rodata.deploy"] = table_address(image, build)
    roles = private_calls(census, build, slots)
    checks = {}
    for name, addr in roles.items():
        body = census.body(addr)
        checks[name] = dict(start=addr, bytes=len(body), same=match_helper(body, build["helpers"][name]))
    slots.update(roles)
    output, report, end = bytearray(raw), [], 0
    require(Counter(x["kind"] for x in build["relocations"]) == {2: 2, 4: 35, 9: 67}, "field count")
    for field in build["relocations"]:
        pos, kind, add = field["offset"], field["kind"], field["addend"]
        require(pos >= end and field["width"] == 4 and raw[pos:pos+4] == bytes(4), "placeholder")
        require(add == -4 or (kind == 2 and pos == 3608 and add == 68), "addend")
        dest = slots[field["symbol"]]
        struct.pack_into("<i", output, pos, dest + add - START - pos)
        report.append(dict(offset=pos, kind=kind, addend=add, symbol_address=hex(dest)))
        end = pos+4
    return bytes(output), report, checks


def calculate(image):
    raw, build = inputs()
    linked, fields, helpers = predict(image, raw, build)
    require(image.fdes[START]["end"] == END and image.body(START, END-START) == linked, "deploy placement")
    return linked, dict(target_sha256=uc.SHA256, start=START, end=END, fields=fields, helpers=helpers,
                        source_sha256=digest(raw), linked_sha256=digest(linked),
                        raw_before=sum(x == y for x, y in zip(raw, linked)), raw_after=len(linked))


if __name__ == "__main__":
    data, report = calculate(uc.load_target())
    require(data == (HERE / "placed.bin").read_bytes(), "stored body")
    require(report == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_216_2234), "report")
    print("HIP deployment: 104 operands, 5746 -> 6160/6160 raw equal")
