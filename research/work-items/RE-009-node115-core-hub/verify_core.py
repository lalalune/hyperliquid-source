"""RE-009. Trace the core Hub construction through its calls and five vtables."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"RE-009-node115-archive-joins"))
from verify_join import (FREE, Image, Object, PANIC, SHA256, UNWIND, at, compare, destination,
                         import_name, load_image, relative, require, sha, signed)

HUB, RELEASE, CHAR = 0x4e33ef0, 0x4e509a0, 0x4e184e0
FMT, ANYHOW = 0x4e184c0, 0x4e507a0
SHIM, FORCE = 0x1692c30, 0x1692b80
ROLES = {
    HUB: ("fp", "Core shard database hub construction"),
    RELEASE: ("rust-core", "Drop the String-backed hub display buffer"),
    CHAR: ("rust-alloc", "String write_char for the hub path"),
    FMT: ("rust-core", "Display failure Debug formatter for hub path rendering"),
    ANYHOW: ("rust-core", "Drop hub preparation error through its vtable"),
    SHIM: ("rust-core", "Core hub static configuration Once vtable shim"),
    FORCE: ("rust-std", "Core hub static configuration Once closure"),
}
MODE = (0x64f01d8, "mode", "BUILD_MODE")
WRITE = (0x64df6f0, 0x1680500, "fmt5write")
TABLE = (0x649daa0, "table", "anon.")
ALLOC = (0x64df480, 0x6355830, "_rjem_malloc")
ONCE = (0x64df9f0, 0x5c87d50, "Once4call")
ERROR = (0x64df6a0, 0x1680c30, "result13unwrap_failed")
FORCE_FIELDS = {
    86: (0x64089b0, "location", "anon."),
    92: (0x64df830, 0x1680c10, "option13unwrap_failed"),
    98: (0x64dffd0, 0x5c9d1a0, "panic_poisoned"),
}
FIELDS = {
    HUB: {
        35: MODE, 84: (0x64e0918, 0x64f06c0, "STATIC_CONFIG"),
        112: (0x1692890, "function", "String"), 124: TABLE, 131: (0x443e39, "literal", "anon."),
        147: WRITE, 171: (0x1696d50, "function", "Display"), 183: TABLE,
        190: (0x43b857, "literal", "anon."), 206: WRITE,
        238: (0x64e0028, 0x15020f0, "ensure_dirs"), 302: (0x5165970, None, "from_iter"),
        349: ALLOC, 376: (0x64df508, "memcpy", "memcpy"), 456: ALLOC,
        518: FREE, 543: FREE, 555: (0x524daa0, None, "BTreeMap"),
        592: (0x64df490, 0x141e251, "handle_alloc_error"),
        604: (0x64f01c0, "mode", "BUILD_MODE"), 626: MODE,
        633: (0x63fe250, "table", "anon."), 640: (0x63fe278, "location", "anon."), 656: ONCE,
        668: (0x9187cf, "literal", "anon."), 675: (0x649db78, "table", "anon."),
        682: (0x649dad0, "location", "anon."), 698: ERROR, 712: (0x918865, "literal", "anon."),
        719: (0x649dbd8, "table", "anon."), 726: (0x649d948, "location", "anon."), 742: ERROR,
        770: (0x6408970, "table", "anon."), 777: (0x6408998, "location", "anon."), 793: ONCE,
        812: (0x64df498, 0x141e264, "handle_error"), 832: (0x524ea80, None, "BTreeMap"),
        865: PANIC, 898: (0x4e523b0, None, "ArcInner"), 917: FREE,
        925: (0x4e521d0, None, "Owned"), 933: UNWIND, 939: PANIC, 945: PANIC,
    },
    RELEASE: {16: FREE},
    CHAR: {113: (0x5963a10, None, "do_reserve_and_handle")},
    FMT: {14: (0x918544, "literal", "anon.")},
    ANYHOW: {}, SHIM: FORCE_FIELDS, FORCE: FORCE_FIELDS,
}
LITERALS = {
    131: b"\xc0\x18/hyperliquid_data/db_hub\0", 190: b"\xc0\0",
    668: b"a Display implementation returned an error unexpectedly",
    712: b"called `Result::unwrap()` on an `Err` value", 14: b"Error",
}
ONCE_SRC = "library/std/src/sync/once.rs"
LOCATIONS = {
    640: (ONCE_SRC, 219, 20), 682: ("library/alloc/src/string.rs", 2916, 14),
    726: ("db/src/db_hub.rs", 25, 38), 777: (ONCE_SRC, 219, 20), 86: (ONCE_SRC, 219, 49),
}
# (size, alignment, offsets to exact entry points)
TABLES = {
    0x649daa0: (24, 8, {0: RELEASE, 24: 0x4e185f0, 32: CHAR, 40: 0x4f2cdb0}),
    0x63fe250: (8, 8, {24: 0x1568980, 32: 0x155fd80}),
    0x649db78: (0, 1, {24: FMT}),
    0x649dbd8: (8, 8, {0: ANYHOW, 24: 0x1457040}),
    0x6408970: (8, 8, {24: SHIM, 32: FORCE}),
}


def extent(img, va):
    return at(img, va, img.exact_fde(va)[1]-va)


def masks(rels):
    return [dict(offset=o, kind=k, addend=a) for o, k, a in rels]


def checked(start, code, raw, rels):
    result = compare(code, raw, rels)
    require(result["relocation_qualified"], f"code {start:#x}")
    for off, (target, _, _) in FIELDS[start].items():
        require(start+off+4+signed(raw, off) == target, f"field {off}")
    return result


class Fixture:
    def __init__(self, binary):
        self.img = Image(binary.read_bytes())
        self.names = {}
        for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
            if len(line.split()) == 4:
                addr, size, _, name = line.split()
                self.names.setdefault(int(addr, 16), {})[name] = int(size, 16)
        deps = binary.parent/"deps"
        stem, = [p.name for p in deps.glob("core_hub-????????????????") if p.samefile(binary)]
        self.objects = []
        for path in sorted(deps.glob(stem+".*.rcgu.o")):
            if not any(s in path.name for s in ("core_hub.", "hub_ownership-", "hub_handles-", "anyhow-")):
                continue
            buf = path.read_bytes()
            if buf.startswith(b"\x7fELF"):
                self.objects.append(Object(buf))
        self.hub, = [va for va, group in self.names.items()
                     if any("9build_hub17h" in n and size > 800 for n, size in group.items())]

    def function(self, va):
        raw = extent(self.img, va)
        names = self.names[va]
        hits = {}
        for ob in self.objects:
            for sec, (name, code, rels) in ob.functions.items():
                if not (names.get(name) == len(raw) == len(code)):
                    continue
                if compare(code, raw, masks(rels))["relocation_qualified"]:
                    hits[code] = ob, sec, name, code, masks(rels)
        result, = hits.values()
        return result


def verify(binary, control):
    node = load_image()
    fx = Fixture(binary)
    linked = fx.img
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    caller = 0x51cf360
    ops = {i.address: i for i in md.disasm(extent(node, caller), caller)}
    for site, addr in [(0x51d04b1, 0x57c4420), (0x51d04c0, HUB), (0x51d04e1, 0x57c5cf0)]:
        require(ops[site].mnemonic == "call" and relative(node, site, b"\xe8") == addr, "caller")
    require(ops[0x51d04be].op_str == "esi, esi" and ops[0x51d04be].mnemonic == "xor"
            and ops[0x51d04cd].op_str == "r12, 0x10" and ops[0x51d04cd].mnemonic == "add"
            and ops[0x51d04d9].op_str == "esi, 0x17", "cache, Arc and router selector")
    if control:
        _, _, name, code, rels = fx.function(fx.hub)
        raw = extent(node, HUB)
        require(len(code) == 953 and len(raw) == 949, "negative control")
        jump = bytes.fromhex("bf08000000be40000000")
        require(raw.index(jump) == 580 and code.index(jump) > 580, "allocation error order")
        return dict(target_sha256=SHA256, start=HUB, end=HUB+len(raw), symbol=name,
                    source_hex=code.hex(), source_size=len(code), relocations=rels,
                    target_body_sha256=sha(raw), target_allocation=raw.index(jump),
                    probe_allocation=code.index(jump)), None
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
                require(old == LOCATIONS[o] and new == (("probe.rs", 74, 24) if o == 726 else old),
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
                if k in (2, 4) or o == 238:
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
    unequal = {0x5165970: (370, 369), 0x4e523b0: (46, 246)}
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
    return dict(target_sha256=SHA256, caller=caller, supporting=supporting,
                records=rows), bodies.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--control", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.binary, args.control)
    outputs = {"control.json" if args.control else "records.json": json.dumps(report, indent=2, sort_keys=True)+"\n"}
    if text is not None:
        outputs["rebuilt.hex"] = text
    for filename, value in outputs.items():
        path = HERE/filename
        if args.write:
            path.write_text(value)
        require(path.read_text() == value, filename)
    print(SHA256, "Capstone", cs.__version__)
    if args.control:
        print("Default branch weight: 953 vs 949, allocation error at", report["probe_allocation"])
    else:
        for row in report["records"]:
            c = row["comparison"]
            print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
                  len(row["references"]), "operands, all byte mutations rejected")
        print(len(report["supporting"]), "additional comparisons, three differences")
