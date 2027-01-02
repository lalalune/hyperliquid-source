"""RE-005 #3912: read-only objects of node #115 action-wire functions, lower half, from compiled input sections.

verify.py            check every number of this packet against #115 and the registry
verify.py --write    link the jump-table cells into linked.bin
verify.py --register write the shard and its pins (run by the landing script)

objects.json holds what the compiler gave: for each object its input section, extent and jump-table labels, and for each
function that names it the relocation (field offset, type, addend) and a digest of the compiled body with its relocation
fields zeroed. compiled.bin holds the compiled bytes. The address of an object is read from the #115 instruction operand
that the relocation describes; the bytes are never taken from #115. Nothing is executed.
"""
import argparse
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "artifacts").is_dir() and (p / "research").is_dir())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/data-windows/action-wire-rodata-low.json"
INDEX = "research/data-windows.json"
PREFIX = "node115-aw-rodata-low-"
RECORDS, SOURCE = REL + "/objects.json", REL + "/compiled.bin"


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(digest(self.data) == SHA, "target digest")
        off, = struct.unpack_from("<Q", self.data, 40)
        size, count, names = struct.unpack_from("<HHH", self.data, 58)
        rows = [struct.unpack_from("<IIQQQQIIQQ", self.data, off + i * size) for i in range(count)]
        text = rows[names][4]
        name = lambda at: self.data[text + at:self.data.index(b"\0", text + at)].decode()
        self.secs = {name(r[0]): (r[3], r[3] + r[5], r[4]) for r in rows if r[3] and r[1] != 8}

    def read(self, section, address, size):
        lo, hi, off = self.secs[section]
        require(lo <= address and address + size <= hi, f"{address:#x} leaves {section}")
        return self.data[off + address - lo:off + address - lo + size]


def zeroed(body, fields):
    b = bytearray(body)
    for off, kind, _ in fields:
        if isinstance(off, bool) or isinstance(kind, bool):
            raise ValueError('field offset/kind must be int, not bool: %r' % ((off, kind),))
        w = 8 if kind == 1 else 4
        require(0 <= off and off + w <= len(b), "field outside the function")
        b[off:off + w] = bytes(w)
    return bytes(b)


def code(node, owners, windows):
    """Check the compiled owners against #115 and return {va: (body, {instruction end by field offset}, starts)}."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = {}
    for va, o in owners.items():
        a = int(va, 16)
        require(windows.get(a) == a + o["size"], f"{va} is not a registered window of {o['size']} bytes")
        body = node.read(".text", a, o["size"])
        require(digest(zeroed(body, o["fields"])) == o["masked_sha256"], f"{va} differs from the compiled function")
        fields, starts, end = {}, set(), 0
        for ins in md.disasm(body, a):
            starts.add(ins.address - a)
            end = ins.address - a + ins.size
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    fields[ins.address - a + ins.disp_offset] = end
        require(end == len(body), f"{va} does not decode")
        out[a] = (body, fields, starts)
    return out


def place(funcs, owners, use):
    """Address of the object that one relocation of a function names, and the address its instruction reads."""
    va, off, addend, inner = use
    a = int(va, 16)
    body, fields, _ = funcs[a]
    require([off, 2, addend] in owners[va]["fields"], f"{va}+{off}: no such PC32 relocation")
    require(off in fields, f"{va}+{off}: not a RIP-relative operand")
    disp, = struct.unpack_from("<i", body, off)
    return a + off + disp - addend - inner, a + fields[off] + disp


def table(obj, bases, at):
    """Offset of the table that holds cell `at`: a section can hold several, each named by its own instruction."""
    return max(b for b in bases if b <= at)


def content(obj, raw, funcs, bases):
    """Compiled bytes with the jump-table cells linked: label address minus table address."""
    b = bytearray(raw)
    if obj["cells"]:
        a = int(obj["users"][0][0], 16)
        require(len({u[0] for u in obj["users"]}) == 1, "table with several owners")
        for at, value, addend in obj["cells"]:
            require(b[at:at + 4] == bytes(4), "cell is not empty in the object file")
            label = value + addend - (at - table(obj, bases, at))
            require(label in funcs[a][2], f"cell {at} of {obj['start']} leads inside an instruction")
            b[at:at + 4] = struct.pack("<i", a + value + addend - int(obj["start"], 16) - at)
    return bytes(b)


def shape(node, obj, b):
    a, kind = int(obj["start"], 16), obj["kind"]
    require(a % max(obj["align"], 1) == 0, f"{obj['start']} alignment")
    if kind == "string":
        require(b.endswith(b"\0") and b.count(b"\0") == 1, f"{obj['start']} string entry")
    elif kind.startswith("cst"):
        require(len(b) == int(kind[3:]), f"{obj['start']} constant entry")
    else:
        require(kind == "section", "kind")


def check(node, doc, raw, windows):
    owners = doc["owners"]
    funcs = code(node, owners, windows)
    rows, last, at, cells = [], 0, 0, 0
    for obj in doc["objects"]:
        a, n = int(obj["start"], 16), obj["size"]
        obj["bases"] = [0] if not obj["cells"] else []
        for use in obj["users"]:
            start, operand = place(funcs, owners, use)
            require(start == a and a <= operand < a + n, f"{use[0]}+{use[1]} does not name {obj['start']}")
            obj["bases"].append(operand - a)
        require(obj["users"], "object without a relocation")
        b = content(obj, raw[at:at + n], funcs, obj["bases"])
        at += n
        shape(node, obj, b)
        require(b == node.read(".rodata", a, n), f"{obj['start']} bytes differ")
        cells += len(obj["cells"])
        for lo, hi in obj["windows"]:
            require(0 <= lo < hi <= n and a + lo >= last, f"{obj['start']} window extent")
            last = a + hi
            rows.append((a + lo, b[lo:hi], obj))
    require(at == len(raw), "compiled.bin length")
    return rows, cells, funcs


def shard(rows):
    """One registry row per window; linked.bin is the byte source because table cells need the link addresses."""
    data, out = bytearray(), []
    for a, b, obj in rows:
        row = dict(id=f"{PREFIX}{a:x}", target="node115", component=obj["component"], label=obj["label"], section=".rodata",
                   address=a, size=len(b), target_body_sha256=digest(b),
                   source=dict(path=REL + "/linked.bin", encoding="binary", offset=len(data), length=len(b), body_sha256=digest(b)),
                   source_kind="rustc 1.95.0 input section" + (", jump-table cells linked" if obj["cells"] else ""),
                   boundary_basis=dict(string="NUL-terminated entry", section="Complete input section").get(
                       obj["kind"], "Complete constant entry") + (" minus bytes registered before" if len(b) != obj["size"] else "")
                   + ", placed by a PC32 relocation of a registered function", evidence=RECORDS, relocations=None)
        if obj.get("dependency"):
            row["dependency"] = obj["dependency"]
        out.append(row)
        data += b
    return bytes(data), dict(schema_version=1, windows=[], data_windows=out)


def registry():
    index = json.loads((ROOT / INDEX).read_text())
    rows = [w for w in index["data_windows"]]
    for path in index["shards"]:
        if path != SHARD:
            rows += json.loads((ROOT / path).read_text()).get("data_windows", [])
    return index, sorted((w["address"], w["address"] + w["size"], w["id"]) for w in rows if w["target"] == "node115")


def controls(node, doc, raw, rows, funcs):
    """Every one-byte change, one-byte shift and swapped cell must be rejected."""
    flips = shifts = swaps = same = 0
    for a, b, obj in rows:
        for i in range(len(b)):
            flips += b[:i] + bytes([b[i] ^ 1]) + b[i + 1:] != node.read(".rodata", a, len(b))
        for d in (-1, 1):
            if node.read(".rodata", a + d, len(b)) == b:
                same += 1
            else:
                shifts += 1
    for obj in doc["objects"]:
        base = int(obj["start"], 16)
        for x, y in zip(obj["cells"], obj["cells"][1:]):
            if x[1] + x[2] - x[0] != y[1] + y[2] - y[0] and table(obj, obj["bases"], x[0]) == table(obj, obj["bases"], y[0]):
                changed = [[x[0], y[1], y[2] - y[0] + x[0]] if c is x else c for c in obj["cells"]]
                b = content(dict(obj, cells=changed), bytes(obj["size"]), funcs, obj["bases"]) if len(obj["cells"]) * 4 == obj["size"] else None
                require(b is None or b != node.read(".rodata", base, obj["size"]), "swapped cell accepted")
                swaps += b is not None
    return flips, shifts, same, swaps


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--register", action="store_true")
    p.add_argument("--write", action="store_true", help="write linked.bin")
    p.add_argument("--check", action="store_true", help="the default")
    args = p.parse_args()
    node = Node()
    doc, raw = json.loads((HERE / "objects.json").read_text()), (HERE / "compiled.bin").read_bytes()
    require(doc["target_sha256"] == SHA, "records target")
    windows = {w["start"]: w["end"] for w in bp.load_registry(ROOT)["windows"] if w["target"] == "node115"}
    rows, cells, funcs = check(node, doc, raw, windows)
    index, taken = registry()
    starts = [t[0] for t in taken]
    for a, b, _ in rows:
        i = bisect.bisect_left(starts, a + len(b)) - 1
        require(i < 0 or taken[i][1] <= a, f"{a:#x} overlaps {taken[i][2]}")
    linked, value = shard(rows)
    if args.write:
        (HERE / "linked.bin").write_bytes(linked)
    if args.register:
        (ROOT / SHARD).write_text(json.dumps(value, indent=1) + "\n")
        index["evidence_sha256"].update({RECORDS: digest((HERE / "objects.json").read_bytes()), REL + "/linked.bin": digest(linked)})
        if SHARD not in index["shards"]:
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2) + "\n")
    require((HERE / "linked.bin").read_bytes() == linked, "linked.bin")
    if (ROOT / SHARD).exists():
        require(json.loads((ROOT / SHARD).read_text()) == value, "shard differs from this packet")
        print("shard equals this packet")
    kinds = {}
    for o in doc["objects"]:
        k = "jump table" if o["cells"] else o["kind"]
        kinds[k] = kinds.get(k, 0) + 1
    print(f"node #115 {SHA}")
    print(f"{len(doc['owners'])} compiled functions equal their #115 functions outside their relocation fields "
          f"({sum(o['size'] for o in doc['owners'].values())} bytes, {sum(len(o['fields']) for o in doc['owners'].values())} fields)")
    print(f"{len(doc['objects'])} objects, {len(raw)} bytes, all equal: " + ", ".join(f"{v} {k}" for k, v in sorted(kinds.items())))
    print(f"{sum(len(o['users']) for o in doc['objects'])} relocations place them; {cells} table cells lead to instruction starts")
    comps = {}
    for a, b, o in rows:
        k = o["component"] + (" / " + o["dependency"] if o.get("dependency") else "")
        c = comps.setdefault(k, [0, 0]); c[0] += 1; c[1] += len(b)
    for k, (n, s) in sorted(comps.items()):
        print(f"  {k}: {n} windows, {s} bytes")
    flips, shifts, same, swaps = controls(node, doc, raw, rows, funcs)
    print(f"controls: {flips} bit flips, {shifts} one-byte shifts and {swaps} exchanged cells rejected; {same} shifts are equal (runs of one byte)")


if __name__ == "__main__":
    main()
