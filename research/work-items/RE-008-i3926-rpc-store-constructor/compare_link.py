"""Check a relocation against the compiler object, independent link and node #115."""
from collections import defaultdict
from pathlib import Path
import struct
import sys

import capstone as cs

from build import ROOT
import targets as plan

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf
from byte_progress import compare, digest, require


def rel32(body, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def read(image, section, address, size):
    at = image._offset(section, address)
    image._offset(section, address + size - 1)
    return image.data[at:at + size]


class Bindings:
    def __init__(self, image):
        self.image = image
        self.relative, self.imports, self.names = {}, {}, defaultdict(set)
        if ".symtab" in image.secs:
            for name, kind, value in image._symtab(".symtab", ".strtab"):
                if value and kind in (1, 2):
                    self.names[value].add(name)
        names = [n for n, _, _ in image._symtab(".dynsym", ".dynstr")]
        for section in (".rela.dyn", ".rela.plt"):
            h = image.secs[section]
            entries = image.data[h["offset"]:h["offset"] + h["size"]]
            for slot, info, add in struct.iter_unpack("<QQq", entries):
                kind = info & 0xffffffff
                if info == 8:
                    self.relative[slot] = add
                elif kind in (6, 7) and add == 0:
                    self.imports[slot] = (kind, names[info >> 32])

    def check_resume(self, pc):
        entry = read(self.image, ".plt", pc, 6)
        require(entry[:2] == b"\xff\x25" and
                self.imports[rel32(entry, pc, 2)] == (7, "_Unwind_Resume"), "resume PLT")

    def check_data(self, dst, value, local):
        if dst in plan.STRINGS:
            name = plan.STRINGS[dst]
            require(read(self.image, ".rodata", value, len(name)) == name, "worker label")
        elif dst == plan.INIT:
            require(read(self.image, ".data", value, 4) == struct.pack("<I", 3), "Once state")
        elif dst in plan.LOCATIONS:
            path, line, column = plan.LOCATIONS[dst]
            require(read(self.image, ".rodata", self.relative[value], len(path)) == path and
                    read(self.image, ".data.rel.ro", value + 8, 16) ==
                    struct.pack("<QII", len(path), line, column), "caller location")
        else:
            if dst == plan.VT:
                size, slots = 136, {0: "rpc..construct", 24: "rpc9construct"}
            else:
                require(dst == plan.ONCE, "unknown table")
                size, slots = 8, {24: "call_once", 32: "call_once"}
                require(value not in self.relative and
                        read(self.image, ".data.rel.ro", value, 8) == bytes(8), "Once drop")
            require(read(self.image, ".data.rel.ro", value + 8, 16) ==
                    struct.pack("<QQ", size, 8), "table layout")
            for off, token in slots.items():
                to = self.relative[value + off]
                require(to in self.image.fdes, "vtable target extent")
                if local:
                    require(any(token in s for s in self.names[to]), "vtable method")
                else:
                    require(to == plan.SLOTS[dst + off], "node vtable")

    def endpoint(self, dst, addr, sym, local):
        if not local:
            require(addr == dst, "node destination")
        if dst in plan.DATA:
            self.check_data(dst, addr, local)
        elif dst == plan.RESUME:
            self.check_resume(addr)
        elif dst in plan.IMPORTS:
            require(self.imports[addr] == (6, plan.IMPORTS[dst]), "GLOB_DAT")
        elif dst in plan.SLOTS:
            if local:
                if addr in self.imports:
                    require(self.imports[addr] == (6, sym), "imported symbol")
                else:
                    require(sym in self.names[self.relative[addr]], "local GOT binding")
            else:
                require(self.relative[addr] == plan.SLOTS[dst] and
                        self.relative[addr] in self.image.fdes, "node GOT binding")
        else:
            require(addr in self.image.fdes, "callee extent")
            if local:
                require(sym in self.names[addr], f"linked call at {dst:#x}: {sym}")


def instructions(raw, address, frame):
    dec = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    ops = list(dec.disasm(raw, address))
    require(sum(i.size for i in ops) == len(raw), "instruction boundary")
    starts = {i.address - address for i in ops}
    for off, length, landing, action in frame["sites"] or []:
        require(length and off in starts and (off+length in starts or off+length == len(raw))
                and (landing in starts if landing else not action), "exception route")
    return {i.address - address + i.size - 4: i for i in ops}


def encode(raw, relocations, start):
    result = bytearray(raw)
    previous = -4
    for row in relocations:
        at = row["offset"]
        require(previous + 4 <= at <= len(raw) - 4 and row["width"] == 4 and
                raw[at:at+4] == bytes(4) and row["addend"] == -4 and
                row["kind"] in (2, 4, 9), "compiler relocation")
        struct.pack_into("<i", result, at, row["destination"] - start - at - 4)
        previous = at
    return bytes(result)


def check_edges(obj, i, src, local, node, pc, start, destinations):
    target = node.image.body(start, len(src))
    linked = local.image.body(pc, len(src))
    ops = instructions(src, 0, obj.frame(i, 0))
    fields, actual, symbols = [], [], []
    for (offset, (kind, index, addend)), dst in zip(sorted(obj.relocations(i).items()),
                                                   destinations, strict=True):
        ins = ops[offset]
        require(ins.size > 4, "short PC-relative instruction")
        indirect = dst in plan.SLOTS or dst in plan.IMPORTS
        expected = 2 if dst in plan.DATA else (9 if indirect else 4)
        if expected == 2:
            require(ins.mnemonic in ("lea", "mov") and "rip" in ins.op_str, "data reference")
        elif indirect and ins.mnemonic == "mov":
            register = ins.op_str.partition(",")[0]
            require("rip" in ins.op_str and any(op.address > ins.address and
                    op.mnemonic == "call" and op.op_str == register for op in ops.values()),
                    "saved indirect call target")
        else:
            require(ins.mnemonic in ("call", "jmp") and ("rip" in ins.op_str) == indirect,
                    f"branch form {start:#x} {dst:#x} {offset}/{kind} {ins.mnemonic} {ins.op_str}")
        require(kind == expected, "relocation kind")
        name = obj.symbol(index)
        if dst in plan.ROLES:
            require(plan.ROLES[dst] in name, f"role {dst:#x} {name}")
        observed = rel32(linked, pc, offset)
        node.endpoint(dst, rel32(target, start, offset), name, False)
        local.endpoint(dst, observed, name, True)
        field = dict(offset=offset, width=4, kind=kind, addend=addend, destination=dst)
        fields.append(field)
        actual.append(dict(field, destination=observed))
        symbols.append((dst, observed, name, obj.syms[index][2]))
    require(encode(src, fields, start) == target, "target placement")
    require(encode(src, actual, pc) == linked, "local placement")
    return fields, symbols


def check_frame(compiled, linked, target):
    out = []
    for frame in (compiled, linked):
        diff = elf.differences(frame, target)
        require(not diff or (diff == ["cfa"] and
                             elf.trimmed(frame["cfa"]) == elf.trimmed(target["cfa"]) and
                             abs(len(frame["cfa"]) - len(target["cfa"])) == 4),
                f"frame mismatch {diff}")
        out.append(len(frame["cfa"]) - len(target["cfa"]))
    return dict(cie=compiled["cie"].hex(), personality=compiled["personality"],
                cfa=compiled["cfa"].hex(), object_and_link_padding=out,
                table=(compiled["lsda"] or b"").hex(), sites=compiled["sites"] or [])


def resolve(root, name, plans, node):
    local = Bindings(elf.Image((root / f"lib{name}.so").read_bytes()))
    candidates = defaultdict(list)
    for path in sorted(root.glob(f"{name}.{name}.*rcgu.o")):
        obj = elf.Object(path.read_bytes())
        for names, index, offset, n in obj.functions():
            if offset == 0 and n == len(obj.section(index)):
                for symbol in names:
                    candidates[symbol].append((obj, index, n))
    if name == "rpc":
        root_addr, root_name = plan.CTOR, "construct"
    else:
        root_addr = plan.TAIL
        root_name, = [s for s in candidates if "drop_in_place$LT$inspect..Tail$GT$" in s]
    pc, = [addr for addr, tags in local.names.items() if root_name in tags and
           local.image.frame(addr)["range"] == node.image.frame(root_addr)["range"]]
    bound = {root_addr: (pc, root_name)}
    records, local_defs = {}, {}
    for start, edges in plans.items():
        pc, sym = bound[start]
        frame = node.image.frame(start)
        # Rust can emit two local functions with identical names, sizes and
        # bytes. A section-defined call must use its own object's section.
        hits = [x for x in candidates[sym] if x[2] == frame["range"] and
                (start not in local_defs or x[:2] == local_defs[start])]
        require(len(hits) == 1, f"ambiguous or missing compiler function {sym} {start:#x}")
        obj, i, size = hits[0]
        raw = obj.section(i)
        fields, symbols = check_edges(obj, i, raw, local, node, pc, start, edges)
        for dst, actual, label, section in symbols:
            if section and dst in plans:
                require(local_defs.setdefault(dst, (obj, section)) == (obj, section), "callee section")
            require(bound.setdefault(dst, (actual, label)) == (actual, label),
                    f"multiple bindings {dst:#x}")
        target = node.image.body(start, size)
        counts = compare(raw, target, fields)
        require(counts["relocation_qualified"], "non-relocation difference")
        unwind = check_frame(obj.frame(i, 0), local.image.frame(pc), frame)
        records[start] = dict(start=start, end=start+size, raw=raw.hex(),
                              source_body_sha256=digest(raw), target_body_sha256=digest(target),
                              relocations=fields, raw_equal=counts["raw_equal_bytes"], unwind=unwind)
    require(len({addr for addr, _ in bound.values()}) == len(bound), "merged destinations")
    if name == "rpc":
        require(local.relative[bound[plan.VT][0]] == bound[plan.WORKER][0], "worker drop binding")
    return records, bound, local
