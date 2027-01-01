"""Static token annotation comparison for RE-012 #3921 on node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
timing = runpy.run_path(str(HERE.parent / "RE-012-info-timed-reads-115/compare.py"))
q = timing["q"]
require, sha, md = q["require"], q["sha"], q["MD"]
READ, DROP, REDUCE = 0x2CFA3F0, 0x2DDD210, 0x231A970
BIND = {
    READ: [
        ("7collect17", 4, 0x2381930), ("5dedup17", 4, REDUCE),
        ("4tree17", 4, 0x23B1980), ("9shrink_to17", 4, 0x24D64B0),
        ("5small17", 4, 0x26C82B0), ("large", 9, 0x64E7FB8),
        ("vec..Vec$LT$$LP$u64", 4, DROP), ("_Unwind_Resume", 4, 0x63F0A50),
        ("vec_deque..VecDeque$LT$$LP$u64", 4, 0x2DE1AF0),
        ("_Unwind_Resume", 4, 0x63F0A50), ("panic_in_cleanup", 9, 0x64DF4C0),
    ],
    DROP: [("drop_in_place$LT$notes..Annotation", 4, 0x2311360),
           ("_rjem_sdallocx", 9, 0x64DF4A0)],
    REDUCE: [("drop_in_place$LT$notes..Annotation", 4, 0x2311360)] * 2,
}
SLOTS = {0x64E7FB8: 0x4F3BAA0, 0x64DF4C0: 0x1680CAB, 0x64DF4A0: 0x635DE30,
         0x64E4EC8: 0x3C07600, 0x64E4DD8: 0x2F05140, 0x64768D8: 0x432B6F}


def graph(raw, va):
    """Canonical traversal with explicit successors for both outcomes."""
    ins = {i.address: i for i in md.disasm(raw, va)}
    require(sum(i.size for i in ins.values()) == len(raw), "decoder stopped")
    order, records = {va: 0}, []
    todo = [va]
    for a in todo:
        i = ins[a]
        name = i.mnemonic
        edges = [a + i.size]
        label = i.bytes.hex()
        if name.startswith("j"):
            dest = q["direct"](i) if name == "jmp" else i.operands[0].imm
            label = name
            edges = [dest] if name == "jmp" else [dest, *edges]
            if name == "jne":
                label, edges = "je", edges[::-1]
        elif name == "call":
            label = "call " + hex(q["direct"](i))
        elif name == "ret":
            edges = []
        for nxt in edges:
            require(nxt in ins, "edge outside instructions")
            if nxt not in order:
                order[nxt] = len(todo)
                todo.append(nxt)
        records.append([label, [order[e] for e in edges]])
    require(all(a in order or i.mnemonic == "nop" for a, i in ins.items()), "unvisited code")
    return records


def section(elf, sec, va, node):
    raw, target = sec.data(), node.code(va)
    fields = []
    compiled = bytearray(raw)
    for r, (tag, kind, dest) in zip(timing["relocations"](elf, sec.name), BIND[va], strict=True):
        off, k, name, addend, _ = r
        require(tag in name and k == kind and addend == -4, "binding")
        require(raw[off:off+4] == bytes(4), "RELA placeholder")
        struct.pack_into("<i", compiled, off, dest + addend - va - off)
        fields.append(dict(offset=off, kind=k, symbol=name, addend=addend, destination=hex(dest)))
    data = dict(start=hex(va), end=hex(va+len(target)), section=sec.name,
                raw=raw.hex(), target=target.hex(), placed=compiled.hex(), fields=fields,
                object_sha256=sha(raw), target_sha256=sha(target), fde=node.frame(va))
    if va == REDUCE:
        require((len(raw), len(target)) == (512, 516), "retain extent mismatch")
        actual = graph(target, va)
        require(graph(bytes(compiled), va) == actual, "reduction graph")
        # Invert the key equality test without exchanging successors.
        changed = bytearray(target)
        require(changed[0x178] == 0x75, "second key branch")
        changed[0x178] ^= 1
        require(graph(bytes(changed), va) != actual, "reversed equality accepted")
        data.update(graph_sha256=sha(json.dumps(actual).encode()), reached=len(actual),
                    source_frame=timing["frame"](elf, sec), target_cfi=node.cfi(va).hex(),
                    target_sites=node.sites(va)[0])
    else:
        require(compiled == target, "full placement")
        for field in fields:
            wrong = compiled.copy()
            wrong[field["offset"]] ^= 1
            require(wrong != target, "altered placement")
        data.update(raw_equal=sum(a == b for a, b in zip(raw, target)),
                    unwind=timing["helper_frame"](node, elf, sec, va))
    return data


def caller(node, va, dest, sites):
    calls = {i.address: i for i in node.instructions(va)
             if i.mnemonic == "call" and i.op_str == hex(dest)}
    require(list(calls) == sites, "call sites")
    return dict(function=hex(va), end=hex(node.frame(va)["end"]), destination=hex(dest),
                calls={hex(a): i.bytes.hex() for a, i in calls.items()})


def thresholds(node):
    ins = {i.address: i for i in node.instructions(READ)}
    result = []
    for addr, operands, jump, dest, expected in (
        (0x2CFA4FC, "rsi, 2", "jae", 0x2CFA5CA, [False, True, True]),
        (0x2CFA5CA, "rsi, 0x15", "jae", 0x2CFA5E4, [False, True, True]),
        (0x2CFA51F, "rdx, 0x40", "jbe", 0x2CFA564, [True, True, False]),
    ):
        cmp = ins[addr]
        branch = ins[addr + cmp.size]
        require((cmp.mnemonic, cmp.op_str, branch.mnemonic, branch.operands[0].imm)
                == ("cmp", operands, jump, dest), "threshold")
        limit = cmp.operands[1].imm
        counts = [limit-1, limit, limit+1]
        taken = [n >= limit if jump == "jae" else n <= limit for n in counts]
        require(taken == expected, "boundary direction")
        result.append(dict(va=hex(addr), raw=(cmp.bytes + branch.bytes).hex(),
                           counts=counts, taken=taken, destination=hex(dest)))
    return result


def anchors(node):
    rel = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    slots = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", rel.data()) if a in SLOTS}
    require(slots == {a: (8, v) for a, v in SLOTS.items()}, "dynamic slots")
    loc = node.read(0x64768D8, 24, ".data.rel.ro")
    require(struct.unpack("<QQII", loc) == (0, 19, 119, 33), "source coordinate")
    require(node.read(0x432B6F, 19, ".rodata") == b"l1/src/spot_meta.rs", "source name")
    ins = node.instructions(0x294CB00)
    refs = [i.address+i.size+i.disp for i in ins if "rip" in i.op_str]
    require(refs == [0x64E4EC8, 0x64E4DD8, 0x64768D8, 0x64DF830], "iterator references")
    return dict(thresholds=thresholds(node), slots={hex(a): hex(v) for a, v in SLOTS.items()}, location=loc.hex(),
                iterator=node.code(0x294CB00).hex(), collector=node.code(0x2381930).hex(),
                incoming=[caller(node, 0x2A5B250, READ, [0x2A5B352, 0x2A5B470]),
                          caller(node, 0x2381930, 0x294CB00, [0x2381950, 0x2381AD2])])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = q["Image"](q["NODE"])
    records = {}
    for path in sorted((args.build / "reader").glob("notes.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        if elf.get_section_by_name(".text.read") is None:
            continue
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            if sec.name == ".text.read":
                va = READ
            elif "5notes5dedup17" in sec.name:
                va = REDUCE
            elif "vec..Vec$LT$$LP$u64" in sec.name and "Annotation" in sec.name:
                va = DROP
            else:
                continue
            require(va not in records and not sym["st_value"] and sym["st_size"] == sec["sh_size"],
                    "unique whole symbol")
            records[va] = section(elf, sec, va, node)
    require(records.keys() == BIND.keys(), "missing section")
    result = dict(target_sha256=q["SHA"], anchors=anchors(node),
                  records=[records[va] for va in BIND])
    content = json.dumps(result, indent=2, sort_keys=True) + "\n"
    path = HERE / "comparison.json"
    if args.write:
        path.write_text(content, encoding="utf-8")
    else:
        require(content == path.read_text(encoding="utf-8"), "comparison drift")
    for va, r in records.items():
        print(hex(va), len(r["raw"])//2, len(r["target"])//2, len(r["fields"]),
              r.get("raw_equal", "graph only"), r["placed"] == r["target"])


if __name__ == "__main__":
    main()
