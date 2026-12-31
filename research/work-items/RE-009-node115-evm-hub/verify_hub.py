"""RE-009. Check both callers, complete EVM hub constructor and four vtables."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"RE-009-node115-core-hub"))
from verify_core import (ALLOC, ERROR, FREE, Fixture, Image, MODE, ONCE, Object, PANIC,
                         SHA256, UNWIND, WRITE, at, compare, destination, extent,
                         import_name, load_image, relative, require, sha, signed)

HUB, CHAR, FMT = 0x38b3ad0, 0x37be3c0, 0x37be350
ROLES = {
    HUB: ("fp", "EVM shard database hub construction"),
    CHAR: ("rust-alloc", "String write_char for EVM hub path rendering"),
    FMT: ("rust-core", "Debug formatter for EVM hub path display failure"),
}
OOM = (0x64df490, 0x141e251, "handle_alloc_error")
CAPACITY = (0x64df498, 0x141e264, "handle_error")
OWNED = (0x38fe5f0, None, "Owned")
VECTOR = (0x38ecc10, None, "Vec")
FIELDS = {
    HUB: {
        38: MODE, 95: (0x1696d50, "function", "Display"),
        107: (0x646ea90, "table", "anon."), 114: (0x43b857, "literal", "anon."),
        130: WRITE, 162: (0x64e0028, 0x15020f0, "ensure_dirs"), 211: ALLOC,
        282: (0x37befd0, None, "4fold"), 362: ALLOC, 468: (0x3577e30, None, "bulk_push"),
        538: FREE, 560: ALLOC, 587: (0x64df508, "memcpy", "memcpy"), 659: ALLOC,
        725: FREE, 733: OWNED, 761: (0x64f01c0, "mode", "BUILD_MODE"), 783: MODE,
        790: (0x63fe250, "table", "anon."), 797: (0x63fe278, "location", "anon."),
        813: ONCE, 825: (0x7a15ae, "literal", "anon."), 832: (0x646ead8, "table", "anon."),
        839: (0x646eac0, "location", "anon."), 855: ERROR, 872: (0x7a1618, "literal", "anon."),
        879: (0x646eaf8, "table", "anon."), 886: (0x646e338, "location", "anon."),
        902: ERROR, 920: OOM, 943: (0x4375ed0, None, "insertion_sort_shift_left"),
        964: OOM, 982: CAPACITY, 998: CAPACITY,
        1011: (0x64e8ff8, 0x36e4490, "driftsort_main"),
        1029: VECTOR, 1037: PANIC, 1058: (0x38eee10, None, "BTreeMap"),
        1073: (0x3d844e0, None, "Vec"), 1081: PANIC, 1099: VECTOR, 1107: PANIC,
        1120: (0x38ea850, None, "ArcInner"), 1128: PANIC, 1160: PANIC, 1186: FREE,
        1194: OWNED, 1202: UNWIND, 1208: PANIC,
    },
    CHAR: {113: (0x43bd910, None, "do_reserve_and_handle")},
    FMT: {14: (0x79eb6b, "literal", "anon.")},
}
LITERALS = {
    114: b"\xc0\0", 825: b"a Display implementation returned an error unexpectedly",
    872: b"called `Result::unwrap()` on an `Err` value", 14: b"Error",
}
LOCATIONS = {
    797: ("library/std/src/sync/once.rs", 219, 20),
    839: ("library/alloc/src/string.rs", 2916, 14), 886: ("db/src/db_hub.rs", 25, 38),
}
TABLES = {
    0x646ea90: (24, 8, {0: 0x38f6c70, 24: 0x37be4d0, 32: CHAR, 40: 0x44dcd70}),
    0x63fe250: (8, 8, {24: 0x1568980, 32: 0x155fd80}),
    0x646ead8: (0, 1, {24: FMT}),
    0x646eaf8: (8, 8, {0: 0x38f5e80, 24: 0x1457040}),
}


def checked(start, code, raw, rels):
    result = compare(code, raw, rels)
    require(result["relocation_qualified"], f"code {start:#x}")
    for off, (target, _, _) in FIELDS[start].items():
        require(start+off+4+signed(raw, off) == target, f"field {off}")
    return result


def callers(node, md):
    results = []
    for base, restore, call, consume, offset, mode in (
        (0x3915d30, 0x3915ed5, 0x3915ee4, 0x3915ef4, 0xc8, "ecx, ecx"),
        (0x434b9f0, 0x434bb4f, 0x434bb5e, 0x434bb73, 0xd0, "ecx, 1"),
    ):
        raw = extent(node, base)
        ops = {i.address: i for i in md.disasm(raw, base)}
        require(sum(i.size for i in ops.values()) == len(raw), "caller decode")
        def instruction(site):
            return ops[site].mnemonic, ops[site].op_str
        require(instruction(restore-(2 if mode.endswith('ecx') else 5)) ==
                ("xor" if mode.endswith("ecx") else "mov", mode), "restore mode")
        require(relative(node, restore, b"\xe8") == 0x44681e0 and
                instruction(restore+5) == ("lea", f"rdi, [rsp + {offset:#x}]") and
                instruction(call-2) == ("xor", "esi, esi") and
                relative(node, call, b"\xe8") == HUB, "restore to default cache")
        slot = relative(node, consume, b"\xff\x15")
        require(instruction(call+13) == ("mov", "rsi, rax") and
                slot == 0x64e9528 and node.relative()[slot] == 0x38c2690, "hub consumer")
        results.append(dict(start=base, end=base+len(raw), sha256=sha(raw), restore=restore,
                            call=call, consume=consume, code=at(node, restore-5, consume+11-restore).hex()))
    return results


class EvmFixture(Fixture):
    def __init__(self, binary):
        self.img = Image(binary.read_bytes())
        self.names = {}
        for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
            if len(line.split()) == 4:
                addr, size, _, name = line.split()
                self.names.setdefault(int(addr, 16), {})[name] = int(size, 16)
        deps = binary.parent/"deps"
        crate = binary.name.replace("-", "_")
        stem, = [p.name for p in deps.glob(crate+"-????????????????") if p.samefile(binary)]
        self.objects = []
        for path in sorted(deps.glob(stem+".*.rcgu.o")):
            if not any(s in path.name for s in (".evm_hub.", ".direct.", "hub_ownership-",
                                                "hub_handles-", "anyhow-")):
                continue
            buf = path.read_bytes()
            if buf.startswith(b"\x7fELF"):
                self.objects.append(Object(buf))
        self.hub, = [va for va, group in self.names.items()
                     if any("9build_hub17h" in n and size in (1211, 1212) for n, size in group.items())]


def control_record(binary, node):
    fx = EvmFixture(binary)
    obj, sec, name, code, rels = fx.function(fx.hub)
    raw = extent(node, HUB)
    require(len(code) == 1211 and len(raw) == 1212 and code[1009] == 0xe8 and
            raw[1009:1011] == b"\xff\x15", "direct sort call")
    field, = [edge for edge in obj.edges(sec) if edge[0] == 1010]
    addr = destination(fx.img, fx.hub, 1010)
    require(field[1:3] == (4, -4) and "driftsort_main" in field[3][0] and
            field[3][0] in fx.names[addr], "direct control symbol")
    return dict(target_sha256=SHA256, start=HUB, end=HUB+len(raw), symbol=name,
                source_hex=code.hex(), relocations=rels, target_body_sha256=sha(raw),
                direct_field=1010, indirect_field=1011, sort=field[3][0])


def verify(binary):
    node = load_image()
    fx = EvmFixture(binary)
    linked = fx.img
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    upstream = callers(node, md)
    live = {HUB: fx.hub}
    rows, bodies, supporting = [], bytearray(), {}
    for start, expected in FIELDS.items():
        raw, va = extent(node, start), live[start]
        obj, sec, symbol, code, rels = fx.function(va)
        require(code == obj.data[sec] and [r["offset"] for r in rels] == list(expected), "object")
        ins = list(md.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw), "full decode")
        refs = []
        for field, (o, k, a, (label, key, pos)) in zip(rels, obj.edges(sec), strict=True):
            target, resolved, tag = expected[o]
            kind = 4 if resolved is None else 9 if isinstance(resolved, int) or resolved == "memcpy" else 2
            addend = 20 if target == 0x64f01d8 else -4
            require(field == dict(offset=o, kind=k, addend=a) and (k, a) == (kind, addend)
                    and code[o:o+4] == bytes(4) and tag in label, f"object field {o} {label}")
            op, = [i for i in ins if i.address+i.size == start+o+4]
            require((op.imm_size if k == 4 else op.disp_size) == 4, "operand width")
            ld = destination(linked, va, o)
            ref = dict(offset=o, destination=target, resolved=resolved, symbol=label)
            if resolved == "literal":
                message = LITERALS[o]
                require(at(node, target, len(message)) == at(linked, ld, len(message)) == message, "text")
                ref["hex"] = message.hex()
            elif resolved == "location":
                old, new = node.location(target, node.relative()), linked.location(ld, linked.relative())
                require(old == LOCATIONS[o] and new == (("hub.rs", 74, 24) if o == 886 else old),
                        "location")
                ref.update(node_location=old, probe_location=new)
            elif resolved == "table":
                size, align, slots = TABLES[target]
                layout = struct.pack("<QQ", size, align)
                require(at(node, target+8, 16) == at(linked, ld+8, 16) == layout, "table layout")
                if 0 not in slots:
                    for img, entry in ((node, target), (linked, ld)):
                        require(entry not in img.relative() and at(img, entry, 8) == bytes(8), "drop")
                entries = []
                for idx, dest in slots.items():
                    other = linked.relative()[ld+idx]
                    require(node.relative()[target+idx] == dest and other in fx.names
                            and live.setdefault(dest, other) == other, "vtable method")
                    entries.append(dict(offset=idx, start=dest, symbols=sorted(fx.names[other])))
                ref.update(size=size, alignment=align, entries=entries)
            elif resolved == "mode":
                base = ld-addend-4
                require(label in fx.names[base] and base in linked.relative()
                        and node.relative()[0x64f01c0] == 0x1568de0
                        and at(node, 0x64f01c8, 24) == at(linked, base+8, 24)
                        and at(node, 0x64f01d8, 4) == b"\x03\0\0\0", "build mode")
            elif target == UNWIND[0]:
                for img, stub in ((node, target), (linked, ld)):
                    require(import_name(img, relative(img, stub, b"\xff\x25"), True) == tag, "PLT")
            elif resolved == "memcpy":
                require(import_name(node, target) == import_name(linked, ld) == tag, "copy")
            else:
                if k == 9:
                    require(node.relative()[target] == resolved, "GOT")
                    ld = linked.relative()[ld]
                name = label.removeprefix(".text.unlikely.").removeprefix(".text.")
                require(name in fx.names[ld], f"linked {name}")
                if k in (2, 4) or o in (162, 1011):
                    dest = resolved if k == 9 else target
                    require(live.setdefault(dest, ld) == ld, "callee")
            refs.append(ref)
        comparison = checked(start, code, raw, rels)
        for i in range(len(raw)):
            changed = bytearray(raw)
            changed[i] ^= 1
            try:
                checked(start, code, changed, rels)
            except ValueError:
                continue
            raise ValueError(f"accepted {start+i:#x}")
        dep, role = ROLES[start]
        rows.append(dict(start=start, end=start+len(raw), role=role, kind=dep, symbol=symbol,
                         target_hex=raw.hex(), target_body_sha256=sha(raw),
                         source_offset=len(bodies), source_body_sha256=sha(code),
                         relocations=rels, references=refs, comparison=comparison))
        bodies.extend(code)
    unequal = {0x37befd0: (335, 250), 0x36e4490: (298, 302),
               0x38ea850: (246, 41), 0x43bd910: (142, 127)}
    for start, va in live.items():
        if start in FIELDS:
            continue
        raw = extent(node, start)
        _, _, name, code, rels = fx.function(va)
        if start in unequal:
            require((len(raw), len(code)) == unequal[start], "helper extent")
            z = "unequal extent"
        else:
            z = compare(code, raw, rels)
            delta = [105, 108, 109] if start == 0x15020f0 else []
            require(z["non_relocation_difference_offsets"] == delta, f"helper {start:#x}")
        supporting[hex(start)] = dict(symbol=name, target_hex=raw.hex(), source_hex=code.hex(),
                                      relocations=rels, comparison=z)
    return dict(target_sha256=SHA256, callers=upstream, supporting=supporting,
                records=rows), bodies.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    control = control_record(args.binary.with_name("direct"), load_image())
    report, text = verify(args.binary)
    for filename, value in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"),
                            ("control.json", json.dumps(control, indent=2, sort_keys=True)+"\n"),
                            ("rebuilt.hex", text)]:
        path = HERE/filename
        if args.write:
            path.write_text(value)
        require(path.read_text() == value, filename)
    print(SHA256, "Capstone", cs.__version__)
    print("Two callers, direct sort control 1211 vs 1212")
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
              len(row["references"]), "operands, all byte mutations rejected")
    print(len(report["supporting"]), "additional comparisons, five differences")
