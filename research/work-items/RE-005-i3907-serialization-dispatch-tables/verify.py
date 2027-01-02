#!/usr/bin/env python3
"""RE-005 #3907. Match compiler dispatch cells and their consumers in Linux node #115."""
import argparse
from collections import Counter
import csv
import json
import os
from pathlib import Path
import struct
import sys

import capstone
from capstone import x86

sys.path.insert(0, str(Path(__file__).resolve().parent))
import objects  # noqa: E402
import unwind_compare_115 as elf  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402

HERE, ROOT = objects.HERE, objects.ROOT
FORK = 0x16087A0
CODECS = HERE.parent / "RE-005-node115-serialization-codec-closure/inventory.tsv"
HIGH = 1 << 63


def inventory():
    require(digest(CODECS.read_bytes()) == "97ac992fda5129f957fbeeca851d9112e9d0271d814f03c681640f917a3149e3",
            "codec inventory changed")
    with CODECS.open() as f:
        bounds = {int(r["start"], 16): int(r["end"], 16)
                  for r in csv.DictReader(f, delimiter="\t") if r["owner"] == "serialization"}
    # The later TCP writer is outside the frozen list.
    bounds[0x2CD8270] = 0x2CD8368
    require(len(bounds) == 193 and sum(b-a for a, b in bounds.items()) == 101677, "reference scope")
    return bounds


def decode(body, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(body, start))
    require(sum(op.size for op in code) == len(body), "incomplete x86 decode")
    return code


def dispatch(code, j):
    """Require data flow from RIP to the very register used for the jump."""
    lea, load, add, jump = code[j-3:j+1]
    require([op.mnemonic for op in (lea, load, add, jump)] == ["lea", "movsxd", "add", "jmp"],
            "dispatch instructions")
    base, dest = lea.operands[0].reg, load.operands[0].reg
    loc, cell = lea.operands[1], load.operands[1]
    require(loc.type == cell.type == x86.X86_OP_MEM and loc.mem.base == x86.X86_REG_RIP and
            not loc.mem.index and loc.mem.disp == lea.disp and lea.disp_size == 4 and
            lea.disp_offset + 4 == lea.size, "RIP base")
    require(cell.size == 4 and cell.mem.scale == 4 and cell.mem.base == base and cell.mem.index and
            not cell.mem.disp and base != dest and load.operands[0].size == 8, "signed table load")
    require([x.reg for x in add.operands] == [dest, base] and jump.operands[0].reg == dest, "table jump")
    return lea.address + lea.size + lea.disp, load.reg_name(cell.mem.index)


def scan(image):
    tables, other = {}, {}
    for a, end in sorted(inventory().items()):
        require(image.frame(a)["range"] == end - a, "owner FDE")
        ins = decode(image.body(a, end-a), a)
        for j, op in enumerate(ins):
            if op.mnemonic != "jmp" or op.operands[0].type == x86.X86_OP_IMM:
                continue
            if op.operands[0].type == x86.X86_OP_MEM:
                require(op.operands[0].mem.base == x86.X86_REG_RIP and
                        image.slots[op.address + op.size + op.disp] == "0x635de30", "other memory jump")
                other[hex(op.address)] = "sdallocx"
            elif j >= 3 and ins[j-2].mnemonic == "movsxd":
                require(a not in tables, "unexpected second dispatch")
                base, index = dispatch(ins, j)
                tables[a] = (base, index, ins, j-3)
            else:
                # The formatter loads the function pointer at vtable +24.
                slot = {0x1608BC2: 0x1608BA5, 0x160995D: 0x1609956, 0x1609A6A: 0x1609A63}
                require(op.address in slot, "unclassified register jump")
                load, = [i for i in ins[:j] if i.address == slot[op.address]]
                reg = op.operands[0].reg
                require(load.mnemonic == "mov" and load.operands[0].reg == reg and
                        load.operands[1].mem.base == reg and load.disp == 24, "formatter jump")
                other[hex(op.address)] = "formatter slot +24"
    require(Counter(other.values()) == {"sdallocx": 7, "formatter slot +24": 3}, "indirect jumps")
    return tables, other


def selector(ops, i, index, count):
    """Distinguish wire range checks from already valid Rust enum representations."""
    def text(op):
        return op.mnemonic + " " + op.op_str

    va = ops[0].address
    pcs = {ins.address for ins in ops}
    if count == 4:
        reg = {"rdx": "edx", "r8": "r8d"}[index]
        require(text(ops[i-3]) == f"add {reg}, 0xffffff05" and text(ops[i-2]) == f"cmp {reg}, 3" and
                ops[i-1].mnemonic == "ja" and ops[i-1].operands[0].imm in pcs, "varint range")
        # The unsigned branch selects exactly markers 251 through 254.
        selected = [n for n in range(256) if ((n + 0xFFFFFF05) & 0xFFFFFFFF) <= 3]
        require(selected == [251, 252, 253, 254], "marker range")
        return "marker 251..254"
    if va in (0x2B6AEA0, 0x2CEAF00, 0x5821AA0, 0x5AAC7C0):
        pos = i-3 if va == 0x5AAC7C0 else i-2
        if pos == i-3:
            require(text(ops[i-1]) == "mov r15d, 1", "response flag")
        require(text(ops[pos]) == f"cmp {index}, {count-1}" and ops[pos+1].mnemonic == "ja" and
                ops[pos+1].operands[0].imm in pcs and ops[pos-1].mnemonic == "mov" and
                ops[pos-1].operands[1].size == 4 and
                ops[pos-1].reg_name(ops[pos-1].operands[0].reg) ==
                {"rax": "eax", "r8": "r8d", "r13": "r13d"}[index], "decoded tag range")
        return "checked u32 tag"
    if va == 0x5861E30:
        require(count == 8 and text(ops[i-4]) == f"cmp {index}, 8" and ops[i-3].mnemonic == "je" and
                ops[i-3].operands[0].imm == 0x5861E8B, "result tag")
        return "EncodeError, success tag 8 skips"
    if va == FORK:
        require(count == 18 and index == "rax" and text(ops[i-1]) == "movzx eax, byte ptr [r12]", "Debug tag")
        return "DecodeError discriminant"
    if count == 12:
        require(index == "rax" and text(ops[i-1]) == "mov rax, qword ptr [r15]", "boxed tag")
        return "boxed enum discriminant"
    if count in (6, 9):
        # The sign mask gives zero on the data arm, and 1..N-1 for the
        # high-bit sentinel values. Both instruction variants add HIGH + 1.
        constant, read, lea, inc, sar, bit_and = ops[i-6:i]
        reg = read.reg_name(read.operands[0].reg)
        bias = constant.reg_name(constant.operands[0].reg)
        aux = lea.reg_name(lea.operands[0].reg)
        require(constant.mnemonic == "movabs" and read.mnemonic == "mov" and read.operands[1].size == 8 and
                reg == index and
                text(lea) == f"lea {aux}, [{reg} + {bias}]" and
                text(sar) == f"sar {index}, 0x3f" and text(bit_and) == f"and {index}, {aux}", "sign mask")
        require((constant.operands[1].imm & (2*HIGH-1), text(inc)) in
                [(HIGH-1, f"add {aux}, 2"), (HIGH, f"inc {aux}")], "niche bias")
        return "vector niche, default 0"
    require(count == 7 and va in (0x581EC90, 0x581F160), "unknown selector")
    move = i - (3 if va == 0x581EC90 else 2)
    aux = "rdx" if index == "rcx" else "rcx"
    require(any(text(x) == "movabs r13, 0x8000000000000000" for x in ops[:move]) and
            [text(x) for x in ops[move-4:move+1]] == [
                f"mov {aux}, {index}", f"xor {aux}, r13", f"test {index}, {index}",
                "mov " + ("ecx" if index == "rcx" else "eax") + ", 2", f"cmovs {index}, {aux}"],
            "forward frame selector")
    return "frame niche, default 2"


def assemble(start, address, cells, boundaries):
    """PC32 S+A-P. The subtraction is from each cell, not from the start of the table."""
    result = bytearray()
    labels = []
    for pos, value, addend in cells:
        require(pos == len(result) and value == 0, "object row order or symbol offset")
        label = value + addend - pos
        require(start + label in boundaries, "case does not start an instruction")
        disp = start + value + addend - (address + pos)
        require(-(1 << 31) <= disp < 1 << 31, "signed cell overflow")
        result += struct.pack("<i", disp)
        labels.append(label)
    return bytes(result), labels


def owner(code, r, start, ops, lea):
    require(len(code) == r["size"] == sum(op.size for op in ops) and digest(code) == r["sha256"],
            "compiler body")
    require(r["lea_field"] == lea.address + lea.disp_offset - start, "wrong table reference")
    fields = [[op.address + op.disp_offset - start, op] for op in ops if op.disp_size and "rip" in op.op_str]
    fields += [[op.address + op.imm_offset - start, op] for op in ops if op.imm_size == 4 and
               (op.group(capstone.CS_GRP_CALL) or op.group(capstone.CS_GRP_JUMP))]
    by_offset = dict(fields)
    rels = []
    for at, kind, add in r["fields"]:
        require(at in by_offset and code[at:at+4] == bytes(4), "compiler text placeholder")
        ins = by_offset.pop(at)
        require(at + start - add == ins.address + ins.size, "PC-relative addend")
        require((kind == 2 and "rip" in ins.op_str) or
                (kind == 4 and ins.bytes[0] in (0xE8, 0xE9)) or
                (kind == 9 and "rip" in ins.op_str and ins.mnemonic in ("call", "jmp", "mov")),
                "operand kind")
        rels.append(dict(offset=at, width=4, kind=kind, addend=add))
    require([r["lea_field"], 2, -4] in r["fields"], "missing table relocation")
    target = b"".join(op.bytes for op in ops)
    metrics = compare(code, target, rels)
    require(metrics["relocation_qualified"], "other owner bytes differ")
    return metrics


def check_table(image, start, ref, body, record):
    address, index, ops, i = ref
    require(record["owner"] == hex(start) and address % 4 == 0, "owner or alignment")
    require(start in objects.RECIPES[record["recipe"]], "wrong owner build")
    stats = owner(body, record, start, ops, ops[i])
    cells = record["cells"]
    guard = selector(ops, i, index, len(cells))
    data, labels = assemble(start, address, cells, {op.address for op in ops})
    offset = image._offset(".rodata", address)
    image._offset(".rodata", address + len(data) - 1)
    captured = image.data[offset:offset+len(data)]
    require(data == captured, f"jump table differs at {address:#x}")
    for label, (d,) in zip(labels, struct.iter_unpack("<i", captured), strict=True):
        require(start + label == address + d, "wrong destination")
    result = dict(owner=hex(start), table=hex(address), selector=guard, block_offsets=labels,
                  raw_equal_bytes=stats["raw_equal_bytes"], fixed_equal_bytes=stats["equal_non_relocation_bytes"],
                  table_size=len(data), table_sha256=digest(data))
    return result, data


def inputs(rows):
    blob = bytearray()
    records = []
    for va, (code, record) in sorted(rows):
        require(hex(va) == record["owner"], "compiler identity")
        records.append(dict(record, offset=len(blob)))
        blob.extend(code)
    return bytes(blob), records


def check_literals(image, record, dispatch_site, literals):
    """Compare all other direct .rodata references in this owner, including imported symbols."""
    va = int(record["owner"], 16)
    table, _, ops, _ = dispatch_site
    start = image.secs[".rodata"]["address"]
    end = start + image.secs[".rodata"]["size"]
    # Obtain the complete set of read-only data uses without consulting the compiler rows.
    refs = {}
    for ins in ops:
        if "rip" not in ins.op_str:
            continue
        target = ins.address + ins.size + ins.disp
        if start <= target < end and target != table:
            refs[ins.address + ins.disp_offset - va] = target
    bounds = struct.pack("<QII", 0, 0, len(record["cells"]) - 1)
    seen_range = False
    for item in record["literals"]:
        pos = item["field"]
        require(pos in refs and [pos, 2, item["addend"]] in record["fields"], "data field")
        dst = refs.pop(pos)
        raw = bytes.fromhex(item["data"])
        offset = image._offset(".rodata", dst)
        require(raw and dst + len(raw) <= end and image.data[offset:offset+len(raw)] == raw, "literal mismatch")
        seen_range |= raw == bounds
        before, users = literals.setdefault(dst, (raw, []))
        require(before == raw, "different compiler extents for the same literal")
        users.append([hex(va), pos])
    require(not refs, "unaccounted direct rodata reference")
    if va in (0x2B6AEA0, 0x2CEAF00, 0x5821AA0, 0x5AAC7C0):
        require(seen_range, "no error range matching the unsigned guard")


def literal_label(data):
    if len(data) == 4:
        return "u32 encoder tag " + str(int.from_bytes(data, "little"))
    if len(data) == 16:
        zero, low, high = struct.unpack("<QII", data)
        require(zero == 0 and bool(low) != bool(high), "unexpected pair of bounds or lengths")
        return f"range 0..={high}" if high else f"formatting constant (0, {low})"
    if not data:
        raise ValueError('empty literal has no label')
    return data.decode()


def verify(image, blob, records):
    tables, others = scan(image)
    require([r["owner"] for r in records] == list(map(hex, sorted(tables))), "dispatch coverage")
    out, results, literals = bytearray(), [], {}
    pos = 0
    for r in records:
        a = int(r["owner"], 16)
        require(r["offset"] == pos, "compiler offset")
        code = blob[pos:pos+r["size"]]
        pos += len(code)
        row, data = check_table(image, a, tables[a], code, r)
        if a != FORK:
            check_literals(image, r, tables[a], literals)
            row["offset"] = len(out)
            out.extend(data)
        results.append(row)
    require(pos == len(blob), "unreferenced compiler bytes")
    items = []
    for dst, (data, users) in sorted(literals.items()):
        items.append(dict(address=hex(dst), label=literal_label(data), size=len(data), offset=len(out),
                          sha256=digest(data), uses=users))
        out.extend(data)
    intervals = [(int(t["table"], 16), t["table_size"]) for t in results]
    intervals += [(int(d["address"], 16), d["size"]) for d in items]
    intervals.sort()
    for (addr, size), (nxt, _) in zip(intervals, intervals[1:]):
        require(addr + size <= nxt, "overlapping objects")
    summary = dict(owners=len(records), text_bytes=pos,
                   raw_equal=sum(r["raw_equal_bytes"] for r in results),
                   fixed_equal=sum(r["fixed_equal_bytes"] for r in results),
                   entries=sum(len(r["block_offsets"]) for r in results),
                   distinct_blocks=sum(len(set(r["block_offsets"])) for r in results),
                   literal_references=sum(len(t["uses"]) for t in items), literals=len(items),
                   newly_registered_bytes=len(out), newly_registered_tables=len(results)-1)
    return bytes(out), dict(target=elf.SHA256, summary=summary, tables=results, literals=items, other_jumps=others)


def encode(report):
    return (json.dumps(report, indent=1) + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true", help="regenerate compiler facts in temporary directories")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.build:
        parser.error("--write requires a fresh --build")
    os.chdir(ROOT)
    if args.build:
        source, records = inputs(objects.collect())
    else:
        source = (HERE / "owners.bin").read_bytes()
        records = json.loads((HERE / "objects.json").read_bytes())
    placed, report = verify(elf.load_target(), source, records)
    print("RE-005 #3907 Linux x86-64 node #115", elf.SHA256)
    for name, content in [("owners.bin", source), ("objects.json", encode(records)),
                          ("placed.bin", placed), ("records.json", encode(report))]:
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        require(content == path.read_bytes(), name + " differs")
        print(digest(content), name)
    for r in report["tables"]:
        print(r["owner"], r["table"], r["selector"], "blocks", *r["block_offsets"])
    print("unclaimed indirect jumps", len(report["other_jumps"]))
    print(report["summary"])


if __name__ == "__main__":
    main()
