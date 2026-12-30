"""Compare node #115 0x4fbc8f0 (profiled-mutex compute returning an Arc clone, reached from node/src/connections.rs)
with the clean-room model.

  python3 -B verify.py --check                 re-derive records.json from the committed model body
  python3 -B verify.py --model OUT/hl --check  also require a fresh build.sh output to equal the committed body
                                               and every relocated operand to pair one-to-one with a model symbol
  python3 -B verify.py --model OUT/hl --write  refresh the model body and records.json from a fresh build
The captured ELF is read as data only.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4fbc8f0, 0x4fbcb34
SYMBOL = re.compile(r"ProfiledMutex.*Peers.*compute")
BODY = "model-peers-snapshot.bin"
GOT_KIND, PLT_KIND, PC_KIND = 41, 4, 2


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Elf:
    def __init__(self, data):
        self.data = data
        phoff, = struct.unpack_from("<Q", data, 0x20)
        count, = struct.unpack_from("<H", data, 0x38)
        self.loads = []
        for i in range(count):
            kind, _, offset, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
            if kind == 1:
                self.loads.append((vaddr, offset, filesz))

    def read(self, va, size):
        for vaddr, offset, filesz in self.loads:
            if vaddr <= va and va + size <= vaddr + filesz:
                return self.data[offset + va - vaddr:offset + va - vaddr + size]
        raise KeyError(hex(va))


def fields(code, base):
    """Four-byte PC-relative operand fields: (offset, kind, destination)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows, covered = [], 0
    for i in md.disasm(code, base):
        covered += i.size
        off = i.address - base
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)\]", i.op_str)
        if m:
            dest = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            kind = GOT_KIND if i.mnemonic == "call" else PC_KIND
            width = 16 if "xmmword" in i.op_str else 8
            rows.append((off + i.size - 4, kind, dest, width))
        elif i.mnemonic in ("call", "jmp") and i.size == 5 and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
            dest = int(i.op_str, 16)
            if not base <= dest < base + len(code):
                rows.append((off + 1, PLT_KIND, dest, 0))
    require(covered == len(code), "disassembly does not cover the body")
    return rows


def lsda_rows(data, start):
    rec = [x for x in fde_extents.eh_frame_records(data)[1] if x["start"] == start]
    require(len(rec) == 1, "FDE not found at " + hex(start))
    elf = Elf(data)
    d = elf.read(rec[0]["lsda"], 256)
    p = 2

    def uleb(p):
        r = s = 0
        while True:
            b = d[p]
            p += 1
            r |= (b & 0x7f) << s
            s += 7
            if b < 0x80:
                return r, p
    require(d[0] == 0xff, "LPStart encoding")
    if d[1] != 0xff:
        _, p = uleb(p)
    require(d[p] == 1, "call-site encoding")
    n, p = uleb(p + 1)
    end, out = p + n, []
    while p < end:
        row = []
        for _ in range(4):
            v, p = uleb(p)
            row.append(v)
        out.append(row)
    return {"end": rec[0]["end"] - start, "ttype_encoding": d[1], "call_sites": out}


def build(target_data, body):
    require(hashlib.sha256(target_data).hexdigest() == TARGET_SHA256, "target SHA-256")
    target = Elf(target_data).read(START, END - START)
    rows = fields(target, START)
    mask = set()
    for off, _, _, _ in rows:
        mask.update(range(off, off + 4))
    require(len(body) == len(target), "length differs")
    diff = [k for k in range(len(target)) if target[k] != body[k]]
    outside = [k for k in diff if k not in mask]
    return {
        "start": START, "end": END, "source_offset": 0,
        "source_body_sha256": hashlib.sha256(body).hexdigest(),
        "target_body_sha256": hashlib.sha256(target).hexdigest(),
        "bytes": len(target), "relocation_bytes": len(mask), "raw_differing_bytes": len(diff),
        "non_relocation_difference_offsets": outside,
        "relocations": [{"offset": off, "kind": kind, "width": 4, "addend": -4} for off, kind, _, _ in rows],
        "target_destinations": [hex(dest) for _, _, dest, _ in rows],
        "lsda": lsda_rows(target_data, START),
    }


def model_body(binary):
    out = subprocess.run(["nm", "-S", "-C", str(binary)], check=True, capture_output=True, text=True).stdout
    rows = [l.split(None, 3) for l in out.splitlines() if SYMBOL.search(l)]
    rows = [r for r in rows if len(r) == 4]
    require(len(rows) == 1, "model symbol not unique")
    data = Path(binary).read_bytes()
    start, size = int(rows[0][0], 16), int(rows[0][1], 16)
    return data, start, Elf(data).read(start, size)


def model_names(binary, data, start, body):
    """Destination name of each relocated model operand, in body order."""
    names = {}
    for line in subprocess.run(["nm", "-C", str(binary)], check=True, capture_output=True, text=True).stdout.splitlines():
        p = line.split(None, 2)
        if len(p) == 3:
            names.setdefault(int(p[0], 16), p[2])
    slots = {}
    for line in subprocess.run(["readelf", "-rW", str(binary)], check=True, capture_output=True, text=True).stdout.splitlines():
        p = line.split()
        if len(p) >= 4 and p[2] == "R_X86_64_RELATIVE":
            slots[int(p[0], 16)] = names.get(int(p[3], 16), p[3])
        elif len(p) >= 5 and p[2] == "R_X86_64_GLOB_DAT":
            slots[int(p[0], 16)] = p[4]
    plt = subprocess.run(["objdump", "-d", "-j", ".plt", str(binary)], capture_output=True, text=True).stdout
    for m in re.finditer(r"^([0-9a-f]+) <(\S+)@plt>:", plt, re.M):
        names[int(m.group(1), 16)] = m.group(2) + "@plt"
    elf = Elf(data)
    out = []
    for _, kind, dest, width in fields(body, start):
        if kind == GOT_KIND:
            out.append("GOT:" + str(slots.get(dest, hex(dest))))
        elif kind == PLT_KIND:
            out.append(names.get(dest, hex(dest)))
        else:
            out.append("data:" + elf.read(dest, width).hex())
    return out


def pair_check(rows, model_rows, target_data):
    """Target destinations and model names must correspond one-to-one; data operands must hold equal values."""
    elf = Elf(target_data)
    pairs = {}
    for dest, name in zip(rows, model_rows):
        if name.startswith("data:"):
            require(elf.read(int(dest, 16), len(name[5:]) // 2).hex() == name[5:], "constant differs at " + dest)
        pairs.setdefault(dest, set()).add(name)
    require(len(rows) == len(model_rows), "relocation count differs")
    require(all(len(v) == 1 for v in pairs.values()), "a target destination pairs with two model names")
    require(len({next(iter(v)) for v in pairs.values()}) == len(pairs), "two target destinations share a model name")
    return {k: next(iter(v)) for k, v in pairs.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target_data = TARGET.read_bytes()
    doc = None
    if args.model:
        data, start, body = model_body(args.model)
        if args.check:
            require(body == (PACKET / BODY).read_bytes(), "fresh model body differs")
        record = build(target_data, body)
        record["operand_pairs"] = pair_check(record["target_destinations"],
                                             model_names(args.model, data, start, body), target_data)
        rec = [x for x in fde_extents.eh_frame_records(data)[1] if x["start"] == start]
        require(len(rec) == 1, "model FDE")
        record["model_lsda_equal"] = lsda_rows(data, start) == record["lsda"]
        require(record["model_lsda_equal"], "LSDA call sites differ")
    else:
        body = (PACKET / BODY).read_bytes()
        record = build(target_data, body)
        old = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)["records"][0]
        record["operand_pairs"] = old["operand_pairs"]
        record["model_lsda_equal"] = old["model_lsda_equal"]
        require(sorted(record["operand_pairs"]) == sorted(set(record["target_destinations"])), "pair keys")
    require(record["non_relocation_difference_offsets"] == [], "non-relocation bytes differ")
    doc = {"records": [record]}
    text = json.dumps(doc, indent=1) + chr(10)
    if args.write:
        (PACKET / BODY).write_bytes(body)
        (PACKET / "records.json").write_text(text)
    require((PACKET / "records.json").read_text() == text, "records.json differs")
    print(json.dumps({"bytes": record["bytes"], "relocation_bytes": record["relocation_bytes"],
                      "raw_differing_bytes": record["raw_differing_bytes"],
                      "non_relocation_differences": len(record["non_relocation_difference_offsets"]),
                      "relocations": len(record["relocations"]), "distinct_destinations": len(record["operand_pairs"]),
                      "lsda_call_sites": len(record["lsda"]["call_sites"]), "model_lsda_equal": record["model_lsda_equal"]}))


if __name__ == "__main__":
    sys.exit(main())
