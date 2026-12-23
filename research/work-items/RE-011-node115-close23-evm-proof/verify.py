"""RE-011 #3918. Predict #115 LOG references from disjoint opcode siblings."""
import csv
import hashlib
import io
import json
import struct
import sys
from collections import Counter
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

ROOT = Path("research/work-items")
SOURCE = ROOT / "RE-002-i11389-revm-optional-cfg"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, path)
    return data


data = pinned(Path("artifacts/node/115/hl-node"), SHA)
models = json.loads(pinned(SOURCE / "records.json",
    "22759065104adaa3b74857f1b43881ed5243e33f4353f8fdb712d3ae3552838b"))
objects = pinned(SOURCE / "bodies.bin",
    "4b557269b613f28d0e294ff1ee22c6d8dc38f12240afab09df5591fc56d7d307")
require(models["target_sha256"] == SHA, "source target")
print("node115", SHA, "compiler sections", digest(objects))
elf = ELFFile(io.BytesIO(data))
fde = {e["start"]: e for e in fde_extents(data)[1] if e["section"] == ".text"}
dyn = {a: (k, v) for section in (".rela.dyn", ".rela.plt")
       for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(section).data())}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
windows = {x["start"]: x for x in catalogue["windows"] if x["target"] == "node115"}


def read(a, n):
    off = next(elf.address_offsets(a, n))
    return data[off:off+n]


def body(a):
    return read(a, fde[a]["end"] - a)


def qualified(a):
    w = windows.get(a)
    return (w and w["relocation_qualified"] and w["end"] == fde[a]["end"]
            and w["target_body_sha256"] == digest(body(a)))


def scope():
    counts = Counter()
    inventory = ROOT / "RE-011-node115-evm-mapped-inventory/inventory.tsv"
    with inventory.open() as src:
        for row in csv.DictReader(src, delimiter="\t"):
            a = int(row["start"], 16)
            require(fde[a]["end"] == int(row["end"], 16), "mapped extent")
            if row["ownership_status"] == "evm_owned":
                label = windows[a]["component"] if qualified(a) else "unresolved"
                counts[label, "FDE"] += 1
                counts[label, "bytes"] += len(body(a))
    print("mapped owned", sorted(counts.items()))
    handlers = {pointer(int(base, 16) + op*8)
                for base in models["tables"] for op in range(256)}
    missing = [a for a in handlers if not qualified(a)]
    print("five templates incl defaults", len(handlers), "unqualified", len(missing),
          "bytes", sum(len(body(a)) for a in missing))
    for dep in (False, True):
        rows = [x for x in catalogue["windows"] if x["component"] == "evm"
                and bool(x.get("dependency")) == dep]
        print("dependency", dep, "windows", len(rows), "raw differences",
              sum(x["bytes"] - x["raw_equal_bytes"] for x in rows))
    print("extent gaps", [hex(x["start"]) for x in catalogue["extent_mismatches"]
                          if x["component"] == "evm"])


def pointer(slot):
    kind, to = dyn[slot]
    require(kind == 8, "expected RELATIVE")
    return to


def imported(slot, kind):
    info, _ = dyn[slot]
    require(info & 0xffffffff == kind, "import kind")
    return elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name


def rip(i):
    require(any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                for o in i.operands), "expected RIP")
    return i.address + i.size + i.disp


def decode(a):
    code = body(a)
    ins = list(md.disasm(code, a))
    require(sum(i.size for i in ins) == len(code), "decode extent")
    return ins


def consumer(a, site):
    ins = decode(a)
    j = next(j for j, i in enumerate(ins) if i.address == site)
    src, dst, n, call = ins[j:j+4]
    require(src.mnemonic == dst.mnemonic == "lea" and src.op_str.startswith("rsi, ")
            and dst.op_str.startswith("rdi, [rsp") and n.mnemonic == "mov"
            and n.op_str == "edx, 0x800" and call.mnemonic == "call"
            and imported(rip(call), 6) == "memcpy", "table consumer")
    base = rip(src)
    entries = [pointer(base + 8*i) for i in range(256)]
    require(all(x in fde for x in entries), "dispatch extent")
    print(f"memcpy {a:x}+{site-a:x} table {base:x}", *(f"{x:x}" for x in entries[160:165]))
    return entries[160:165]


def fields(a):
    code = body(a)
    require(qualified(a) and fde[a]["lsda"], "handler provenance")
    model, = [m for m in models["models"] if m["length"] == len(code)
              and "4host3log" in m["symbol"]]
    obj = objects[model["offset"]:model["offset"]+len(code)]
    require(digest(obj) == model["body_sha256"], "compiler section")
    ins = decode(a)
    starts = {i.address for i in ins}
    operands = {}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts,
                    "branch outside handler CFG")
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            operands[i.address-a+i.imm_offset] = (4, i.imm_size)
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
            operands[i.address-a+i.disp_offset] = (2 if i.mnemonic == "lea" else 9, i.disp_size)
    rels = model["relocations"]
    require(operands == {r["offset"]: (r["type"], r["width"]) for r in rels}, "ELF fields")
    fixed = set(range(len(code)))
    for r in rels:
        o = r["offset"]
        require(r["width"] == 4 and r["addend"] == -4 and obj[o:o+4] == bytes(4), "RELA")
        fixed.difference_update(range(o, o+4))
    require(len(fixed) + 4*len(rels) == len(code) and all(obj[i] == code[i] for i in fixed),
            "fixed bytes")
    diff = [i for i, (x, y) in enumerate(zip(obj, code)) if x != y]
    require(diff == windows[a]["raw_difference_offsets"], "registered baseline")
    return rels, len(diff)


def key(r):
    return r["type"], r["symbol"]


def infer(a, rels):
    placements = {}
    for r in rels:
        p = a + r["offset"]
        s = p + int.from_bytes(read(p, 4), "little", signed=True) - r["addend"]
        require(placements.setdefault(key(r), s) == s, "inconsistent sibling")
    return placements


def compare(a, rels, placements, code):
    for r in rels:
        o = r["offset"]
        expected = placements[key(r)] + r["addend"] - (a + o)
        require(struct.unpack_from("<i", code, o)[0] == expected, "predicted field mismatch")


def reject(fn):
    try:
        fn()
    except ValueError as exc:
        require(str(exc) == "predicted field mismatch", "unexpected rejection")
        return
    raise ValueError("control accepted")


def validate(placements):
    for (kind, name), addr in sorted(placements.items()):
        detail = ""
        if name == "_Unwind_Resume":
            stub = next(md.disasm(read(addr, 16), addr))
            require(stub.mnemonic == "jmp" and imported(rip(stub), 7) == name, "unwind import")
            detail = f"JUMP_SLOT {rip(stub):x}"
        elif name == "memcpy":
            require(imported(addr, 6) == name, "GLOB_DAT")
            detail = "GLOB_DAT"
        elif "VTABLE" in name or name.endswith(".10"):
            base = pointer(addr) if kind == 9 else addr
            callbacks = [pointer(base + i*8) for i in range(5)]
            require(all(x in fde for x in callbacks), "callback table")
            if name.endswith(".10"):
                require(any(rip(i) == base for i in decode(callbacks[0]) if i.mnemonic == "lea"),
                        "self reference")
            detail = f"{base:x} callbacks " + " ".join(f"{x:x}" for x in callbacks)
        elif kind == 2:
            n, line, col = struct.unpack("<QII", read(addr+8, 16))
            path = read(pointer(addr), n).decode().split("/")[-1]
            require((path, line, col) == {
                "9": ("gas_params.rs", 574, 29), "43": ("interpreter_types.rs", 142, 28),
                "5": ("shared_memory.rs", 228, 25), "6": ("shared_memory.rs", 228, 45)
            }[name.split(".")[-1]], "Location")
            detail = f"{path}:{line}:{col}"
        else:
            dest = pointer(addr) if kind == 9 else addr
            require(qualified(dest), "unqualified helper")
            detail = f"{dest:x} size={len(body(dest))} {windows[dest]['id']}"
        print(f"  {kind} {name} {addr:x} {detail}")


def run():
    b = consumer(0x4345480, 0x434571c)
    require(b == consumer(0x433e7a0, 0x433edfc), "family B")
    c = consumer(0x4f00f10, 0x4f00fe2)
    require(len(set(b+c)) == 10, "distinct handlers")
    totals = Counter()
    for family, group, other in (("B", b, c), ("C", c, b)):
        rows = [fields(a) for a in group]
        maps = {n: infer(group[n], rows[n][0]) for n in (2, 3)}
        require(maps[2] == maps[3], "sibling disagreement")
        print(family, "LOG2 placements")
        validate(maps[2])
        for n, (a, (rels, diff)) in enumerate(zip(group, rows)):
            peer = 3 if n == 2 else 2
            code = body(a)
            compare(a, rels, maps[peer], code)
            reject(lambda: compare(a, rels, infer(other[peer], fields(other[peer])[0]), code))
            for r in rels:
                broken = bytearray(code)
                broken[r["offset"]] ^= 1
                reject(lambda: compare(a, rels, maps[peer], broken))
            totals.update(bytes=len(code), raw_diff=diff, fields=len(rels))
            if n != 2:
                totals.update(held_bytes=len(code), held_diff=diff, held_fields=len(rels))
            print(f"LOG{n} {a:x} lsda={fde[a]['lsda']:x} peer=LOG{peer} bytes={len(code)}",
                  f"raw_diff={diff} predicted_diff=0 fields=",
                  ",".join(str(x["offset"]) for x in rels))
    print(dict(totals), "rejected", totals["fields"], "corrupt fields and 10 cross-family maps")


if __name__ == "__main__":
    if sys.argv[1:] == ["--scope"]:
        scope()
    else:
        run()
