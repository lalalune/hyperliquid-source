#!/usr/bin/env python3
"""RE-005 #3907. Check the remaining directly referenced serialization data in #115."""
from collections import Counter, defaultdict
import csv
import json
import os
from pathlib import Path
import runpy
import struct
import sys
import argparse

import capstone
from capstone import x86

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sources as src  # noqa: E402
from sources import HERE, ITEMS, ROOT, digest, elf, require  # noqa: E402
from byte_progress import compare  # noqa: E402

INVENTORY = runpy.run_path(str(src.PRIOR / "verify.py"))["inventory"]
REFS = ITEMS / (src.SER + "data-references") / "references.tsv"
# Destinations left uncovered in the reference inventory. Only coordinates,
# never bytes from its "contents" column, are used here.
STRINGS = {
    0x43B857, 0x448063, 0x4553C0, 0x4561F0, 0x458F10, 0x4592A8, 0x459870, 0x459990, 0x459F4C,
    0x45A178, 0x46E7C2, 0x46E7C4, 0x46E7C5, 0x46E84C, 0x46E84D, 0x46E92E, 0x5EB093, 0x5EB108,
    0x5EB150, 0x5EB1B5, 0x5EB225, 0x5F430E, 0x5F7356, 0x60F7B7, 0x60F7F5, 0x618058, 0x9173DF,
    0x917411, 0x919611, 0x936686, 0x938568, 0x938666, 0x93A9F1,
}
# Operation -> path VA, Location copies, following panic call slot and its target.
SITES = {
    "count": (0x439C31, [0x642DBD0, 0x643B688, 0x6440BD8, 0x64B0EF0, 0x64BCB78],
              "panic_const_add_overflow", 0x64DF520, 0x1681DA0),
    "refund": (0x434850, [0x642E2A0, 0x644F3A0, 0x64B0FF0], "panic_const_sub_overflow", 0x64DF848, 0x1681E40),
    "words": (0x437B43, [0x644F218, 0x64B0F08], "unwrap_failed", 0x64DF830, 0x1680C10),
    "consumed": (0x444056, [0x64B0F20], "panic_const_sub_overflow", 0x64DF848, 0x1681E40),
    "navigate": (0x43A956, [src.TREE], "unwrap_failed", 0x64DF830, 0x1680C10),
}
LOCATION = {addr: key for key, (_, copies, *_) in SITES.items() for addr in copies}
DIRECT = STRINGS | set(LOCATION) | {src.ADAPTER}
CORE = {0x46E7C2, 0x46E7C4, 0x46E7C5, 0x46E84C, 0x46E84D, 0x46E92E, src.ADAPTER}


def scan(image):
    """Read the reference list's users, then check every actual RIP-relative operand independently."""
    with REFS.open() as f:
        expected = {int(r["address"], 16): {int(x, 16) for x in r["users"].split()}
                    for r in csv.DictReader(f, delimiter="\t") if int(r["address"], 16) in DIRECT}
    require(expected.keys() == DIRECT, "inventory coverage")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    users, references = defaultdict(set), {}
    for va, end in INVENTORY().items():
        require(image.frame(va)["range"] == end-va, "reference FDE")
        ops = list(md.disasm(image.body(va, end-va), va))
        require(sum(ins.size for ins in ops) == end-va, "disassembly")
        for i, op in enumerate(ops):
            for mem in op.operands:
                if mem.type != x86.X86_OP_MEM or mem.mem.base != x86.X86_REG_RIP:
                    continue
                dst = op.address + op.size + mem.mem.disp
                if dst not in DIRECT:
                    continue
                pos = op.address + op.disp_offset - va
                add = op.disp_offset - op.size
                require(add in (-4, -5) and (va, pos) not in references, "RIP field")
                if dst in LOCATION:
                    _, _, _, slot, impl = SITES[LOCATION[dst]]
                    call = ops[i+1]
                    require(op.mnemonic == "lea" and call.bytes[:2] == b"\xff\x15" and
                            call.address + call.size + call.disp == slot and image.slots[slot] == hex(impl)
                            and impl in image.fdes, "panic edge")
                users[dst].add(va)
                references[va, pos] = (dst, add)
    require(users == expected and len(references) == 119, "caller inventory")
    return references


def method_frame(frame):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in frame.items() if k in elf.FIELDS}


def compare_owner(image, row, code):
    va = int(row["start"], 16)
    f = image.frame(va)
    require(len(code) == f["range"] == row["size"] and digest(code) == row["sha256"], "wrong owner")
    rels = []
    for pos, kind, add in row["fields"]:
        require(kind in (2, 4, 9) and add in (-4, -5) and code[pos:pos+4] == bytes(4), "text field")
        rels.append(dict(offset=pos, type=kind, width=4, addend=add))
    stats = compare(code, image.body(va, len(code)), rels)
    require(stats["relocation_qualified"], "non-field owner difference")
    if "method" in row:
        require(src.METHODS[row["slot"]] == (row["method"], va) and
                row["unwind"] == method_frame(f), "method or unwind mismatch")
    return dict(start=hex(va), raw=stats["raw_equal_bytes"], size=len(code),
                fixed=stats["equal_non_relocation_bytes"])


def recover(image, compiler, facts, references):
    candidates, support, locations = {}, [], {}
    fields = set()
    cursor = 0
    for row in facts["functions"]:
        va, n = int(row["start"], 16), row["size"]
        require(row["offset"] == cursor, "section offset")
        support.append(compare_owner(image, row, compiler[cursor:cursor+n]))
        cursor += n
        for key, item in row.get("bindings", {}).items():
            pos = int(key)
            dst, add = references[va, pos]
            require([pos, 2, add] in row["fields"], "missing data relocation in compiler")
            fields.add((va, pos))
            if dst == src.TREE:
                locations["navigate"] = item
            elif dst == 0x64B0F20:
                # This particular older compiler probe locates its subtraction
                # in a different file. Keep that as a negative control.
                require((va, item["path"], item["line"], item["column"]) ==
                        (src.EVM, "bincode_fork/src/lib.rs", 245, 22), "earlier reader layout")
            else:
                require(dst in STRINGS or dst == src.ADAPTER, "unexpected binding")
                raw = bytes.fromhex(item["raw"])
                require(candidates.setdefault(dst, raw) == raw, "inconsistent shared literal")
    require(cursor == len(compiler) and len(fields) == 57 and
            {site for site, (addr, _) in references.items() if addr not in LOCATION} <= fields,
            "missing owner fields")
    require(candidates.keys() == STRINGS | {src.ADAPTER}, "literal set")
    ops = facts["operations"]
    for op in ("count", "refund", "words", "consumed"):
        record = ops[op]
        entries = record["records"]
        require(len(entries) == (2 if op == "words" else 1), "operation locations")
        item = entries[0]
        require(item["panic"] == SITES[op][2], "compiler panic symbol")
        locations[op] = item
    secondary = ops["words"]["records"][1]
    require(all(secondary[k] == locations["refund"][k] for k in ("raw", "path", "panic")), "array refund")
    rels = {src.ADAPTER: [(pos, va) for pos, (_, va) in src.METHODS.items()]}
    for name, (path, copies, *_) in SITES.items():
        item = locations[name]
        data, file = bytes.fromhex(item["raw"]), item["path"].encode()
        require(data == struct.pack("<QQII", 0, len(file), item["line"], item["column"]), "Location")
        candidates[path] = file
        for va in copies:
            candidates[va] = data
            rels[va] = [(0, path)]
    return candidates, rels, support


def dynamic(image):
    section = image.secs[".rela.dyn"]
    raw = image.data[section["offset"]:section["offset"] + section["size"]]
    out = {}
    for va, info, add in struct.iter_unpack("<QQq", raw):
        if va in out:
            raise ValueError('duplicate dynamic relocation VA: %#x' % va)
        out[va] = (info & 0xffffffff, add)
    return out


def compare_data(image, relocations, va, raw, slots):
    section = ".data.rel.ro" if va in LOCATION or va == src.ADAPTER else ".rodata"
    start = image._offset(section, va)
    image._offset(section, va + len(raw) - 1)
    require(raw and image.data[start:start+len(raw)] == raw, f"object mismatch {va:#x}")
    actual = {pos: relocations[va+pos] for pos in range(len(raw)) if va+pos in relocations}
    expected = {pos: (8, dst) for pos, dst in slots}
    require(actual == expected and len(slots) == len(actual), "RELATIVE slot mismatch")
    for pos in actual:
        require(raw[pos:pos+8] == bytes(8), "nonzero file pointer")
    return section


def ownership(va):
    if va in CORE:
        return "rust-core"
    if va in (src.TREE, SITES["navigate"][0]):
        return "rust-alloc"
    return "serialization"


def verify(image, compiler, facts):
    references = scan(image)
    candidates, slots, methods = recover(image, compiler, facts, references)
    dynamic_slots = dynamic(image)
    callers = defaultdict(list)
    for (caller, field), (va, _) in sorted(references.items()):
        callers[va].append([hex(caller), field])
    blob, rows = bytearray(), []
    end = 0
    totals = Counter()
    files = {spec[0]: name for name, spec in SITES.items()}
    for va, raw in sorted(candidates.items()):
        require(va >= end, "overlapping data")
        end = va + len(raw)
        fixups = slots.get(va, [])
        section = compare_data(image, dynamic_slots, va, raw, fixups)
        kind = ("PadAdapter" if va == src.ADAPTER else "Location " + LOCATION[va] if va in LOCATION
                else "file " + files[va] if va in files else "diagnostic literal")
        owner = ownership(va)
        totals[owner] += len(raw)
        rows.append(dict(address=hex(va), offset=len(blob), size=len(raw), kind=kind, owner=owner,
                         section=section, sha256=digest(raw), uses=callers[va],
                         relocations=[dict(offset=pos, kind=8, width=8, addend=addr) for pos, addr in fixups]))
        blob.extend(raw)
    summary = dict(users=len({a for a, _ in references}), references=len(references),
                   location_uses=sum(a in LOCATION for a, _ in references.values()),
                   data_objects=len(rows), raw_bytes=len(blob), relative_slots=sum(map(len, slots.values())),
                   bytes_by_owner=dict(totals), support_functions=len(methods), support_bytes=len(compiler),
                   unplaced_equal=sum(x["raw"] for x in methods), non_field_equal=sum(x["fixed"] for x in methods))
    return bytes(blob), dict(target=elf.SHA256, summary=summary, data=rows, support=methods)


def dump(obj):
    return (json.dumps(obj, indent=1) + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.build:
        parser.error("--write requires --build")
    os.chdir(ROOT)
    if args.build:
        code, facts = src.pack(*src.collect())
    else:
        code = (HERE / "owners.bin").read_bytes()
        facts = json.loads((HERE / "compiler.json").read_bytes())
    data, results = verify(elf.load_target(), code, facts)
    print("RE-005 #3907 Linux x86-64 node #115", elf.SHA256)
    for name, value in [("compiler.json", dump(facts)), ("owners.bin", code),
                        ("records.json", dump(results)), ("placed.bin", data)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
        print(digest(value), name)
    for r in results["data"]:
        print(r["address"], r["kind"], r["size"], "bytes,", len(r["uses"]), "direct refs,",
              len(r["relocations"]), "slots,", r["owner"])
    print("Earlier EvmKvs probe has bincode_fork/src/lib.rs 245:22, target z_forks/bincode-fork/src/lib.rs 171:22")
    print(results["summary"])


if __name__ == "__main__":
    main()
