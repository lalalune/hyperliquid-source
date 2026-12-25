"""RE-007 #3916. Resolve both objects with both destination FDEs unavailable."""
from bisect import bisect_right
from copy import copy
import struct

import capstone as cs

from byte_progress import digest, require

# All sites below belong to other functions. Keys are fragments of compiler
# symbol names. The resolved addresses come from decoding the other functions.
EDGES = {
    "5scale17h": (4, 0x57CC7E0, 0x57CC9E0, "call"),
    "drop_in_place$LT$spot..RiskError": (4, 0x3D4EB60, 0x3D4EB8B, "call"),
    "_Unwind_Resume": (4, 0x3D4EB60, 0x3D4EBA9, "call"),
    "panic_in_cleanup": (9, 0x3D4EB60, 0x3D4EBAE, "call"),
    "option13unwrap_failed": (9, 0x3C47660, 0x3C47694, "call"),
    "result13unwrap_failed": (9, 0x3D37D70, 0x3D37E51, "call"),
    "__udivti3": (9, 0x3F10820, 0x3F1086D, "call"),
    "wei..Wei$u20$as$u20$core..fmt..Debug": (9, 0x3BFD3C0, 0x3BFD877, "mov"),
    "format_inner": (9, 0x3BFD3C0, 0x3BFD9B2, "call"),
    "_rjem_sdallocx": (9, 0x3BFD3C0, 0x3BFD77B, "call"),
}
# A neighboring allocation calculation reads all seven constants. The two
# vector inputs are each full 16-byte objects, even for a scalar movq.
CONSTANTS = {
    struct.pack("<4I", 0x43300000, 0x45300000, 0, 0): (0x3D4EA50, "punpckldq"),
    struct.pack("<2d", 2**52, 2**84): (0x3D4EA58, "subpd"),
    struct.pack("<d", 1.01): (0x3D4EA39, "movsd"),
    struct.pack("<d", float("inf")): (0x3D4EA74, "ucomisd"),
    struct.pack("<d", 2**63): (0x3D4EAA4, "subsd"),
    struct.pack("<d", 2**64 - 2048): (0x3D4EAC5, "ucomisd"),
    struct.pack("<d", 2**64): (0x3D4EA82, "ucomisd"),
}
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def hidden(node, zones):
    """Retain section/row metadata and erase the entire interval of each FDE."""
    image = copy(node)
    image.data = bytearray(node.data)
    for va, n in zones:
        require(node.fdes[va]["end"] == va+n, "redaction extent")
        at = node._offset(".text", va)
        image.data[at:at+n] = bytes(n)
        require(not any(image.body(va, n)), "unhidden target")
    return image


def occurrences(image, section, pattern):
    s = image.secs[section]
    p, end = s["offset"], s["offset"] + s["size"]
    while (p := image.data.find(pattern, p, end)) != -1:
        yield p + s["address"] - s["offset"]
        p += 1


def operand(ins):
    tail = ins.operands[-1]
    if tail.type == cs.CS_OP_IMM:
        require(ins.bytes[0] == 0xe8 and ins.size == 5 and ins.imm_size == 4, "direct call")
        return 4, tail.imm
    require(tail.type == cs.CS_OP_MEM and tail.mem.base == cs.x86.X86_REG_RIP and
            not tail.mem.index and ins.disp_offset+4 == ins.size and
            struct.unpack("<i", ins.bytes[-4:])[0] == tail.mem.disp, "RIP field")
    return (9 if ins.mnemonic in ("call", "mov") else 2), ins.address + ins.size + tail.mem.disp


def sole_message(image, msg):
    """Identify the Result format literal by elimination among identical copies.

    Each excluded copy has a real LEA RDI, [RIP+disp32] instruction in an
    outside FDE. Search for the fixed prefix, verify from the FDE boundary.
    """
    sites = {va: [] for va in occurrences(image, ".rodata", msg)}
    starts = sorted(image.fdes)
    for site in occurrences(image, ".text", b"\x48\x8d\x3d"):
        dst = site + 7 + struct.unpack("<i", image.body(site+3, 4))[0]
        if dst in sites:
            owner = starts[bisect_right(starts, site)-1]
            if owner <= site and site+7 <= image.fdes[owner]["end"]:
                sites[dst].append((site-owner, owner))
    require(len(sites) == 96, "Result literal copies")
    unclaimed, = [dst for dst, refs in sites.items() if not refs]
    for dst, refs in sites.items():
        if not refs:
            continue
        off, owner = min(refs)
        instructions = list(DIS.disasm_lite(image.body(owner, off+7), owner))
        require(instructions[-1][:3] == (owner+off, 7, "lea"), "outside LEA boundary")
        print("Result copy", hex(dst), "outside LEA", hex(owner), hex(owner+off))
    print("remaining literal", hex(unclaimed), "of", len(sites))
    return unclaimed


class Resolver:
    def __init__(self, image, source):
        self.image = image
        self.lines = source.read_text().splitlines()
        self.readers = {}
        self.anchors = {}
        self.edges = {key: self.site(*args) for key, args in EDGES.items()}
        # Cross-check the two drops (normal and unwind) and two references
        # to the Wei method in the parent of collect_rows.
        self.drop = self.site(4, 0x3D4EB60, 0x3D4EBA1, "call")
        require(self.drop == self.edges["drop_in_place$LT$spot..RiskError"], "common drop")
        require(self.site(9, 0x3BFD3C0, 0x3BFD992, "mov") ==
                self.edges["wei..Wei$u20$as$u20$core..fmt..Debug"], "Wei slot")
        self.meta = self.site(2, 0x3C47660, 0x3C4768D, "lea")
        self.rows, = self.locate("spot_clearinghouse")
        # Six contiguous cl_trait Locations form a unique run. Source order
        # associates the conversion and five additions, independently of
        # LLVM's reordering of the cold blocks.
        group = self.locate("cl_trait")
        first, = [a for a in group if all(a+24*i in group for i in range(6))]
        self.cl = sorted((first+24*i for i in range(6)), key=self.line)
        require(len(set(map(self.line, self.cl))) == 6, "distinct panic lines")
        self.msg = None

    def site(self, kind, owner, address, opcode):
        n = self.image.fdes[owner]["end"] - owner
        if owner not in self.readers:
            seq = list(DIS.disasm(self.image.body(owner, n), owner))
            require(sum(i.size for i in seq) == n, "incomplete outside decode")
            self.readers[owner] = {i.address: i for i in seq}
        ins = self.readers[owner][address]
        ty, dest = operand(ins)
        require(ins.mnemonic == opcode and ty == kind, "outside opcode and type")
        entry = dict(fde=hex(owner), raw=ins.bytes.hex(), target=hex(dest))
        if kind == 9:
            self.image._offset(".got", dest)
            callee = self.image.slots[dest]
            require(int(callee, 16) in self.image.fdes, "GOT callee")
            entry["callee"] = callee
        if hex(address) not in self.anchors:
            print("outside", hex(address), entry)
        self.anchors[hex(address)] = entry
        return dest

    def locate(self, stem):
        path = f"l1/src/spot_clearinghouse/{stem}.rs".encode()
        pointers = {hex(a) for a in occurrences(self.image, ".rodata", path + b"\0")}
        return [a for a, name in self.image.slots.items() if name in pointers and
                struct.unpack_from("<Q", self.image.data,
                                   self.image._offset(".data.rel.ro", a+8))[0] == len(path)]

    def line(self, va):
        return struct.unpack_from("<I", self.image.data, self.image._offset(".data.rel.ro", va+16))[0]

    def location(self, ref):
        row, column = struct.unpack_from("<II", ref, 16)
        stmt = self.lines[row-1]
        require(stmt[column-1:].startswith(("add(", "unwrap()")), "source statement")
        if "meta.tokens.get(index)" in stmt:
            return self.meta
        if "estimate(weight, target, denom)" in stmt:
            return self.rows
        if "compute(index, meta, raw, price)" in stmt:
            return self.cl[0]
        adds = [i for i, text in enumerate(self.lines, 1) if "add(p.field(" in text]
        require(len(adds) == 5 and row in adds, "source add")
        return self.cl[1 + adds.index(row)]

    def resolve(self, obj, index, kind):
        _, _, sec, offset, _ = obj.syms[index]
        name = obj.symbol(index)
        if kind != 2:
            role, = [key for key in EDGES if key in name]
            require(kind == EDGES[role][0], "helper role")
            return self.edges[role]
        label = obj.section_name(sec)
        ref = obj.section(sec)[offset:]
        if label.startswith(".rodata.cst"):
            value = ref[:int(label.removeprefix(".rodata.cst"))]
            site, opcode = CONSTANTS[value]
            dest = self.site(2, 0x3D4E900, site, opcode)
            at = self.image._offset(".rodata", dest)
            require(self.image.data[at:at+len(value)] == value, "constant")
            return dest
        if label.startswith(".data.rel.ro"):
            if len(ref) == 24:
                return self.location(ref)
            require(len(ref) == 32 and ref[8:24] == struct.pack("<QQ", 112, 16), "vtable dimensions")
            # One table has this destructor and layout. The separate object
            # comparison validates the method at +24 and the source pointers.
            dest, = [a for a, name in self.image.slots.items() if name == hex(self.drop)
                     and a+24 in self.image.slots and self.table_size_align(a) == ref[8:24]]
            return dest
        require(label.startswith(".rodata"), "other literal")
        if ref == b"called `Result::unwrap()` on an `Err` value":
            if self.msg is None:
                self.msg = sole_message(self.image, ref)
            return self.msg
        require(ref.startswith(b"8error while computing existing token balances"), "format arguments")
        dest, = occurrences(self.image, ".rodata", ref)
        return dest

    def table_size_align(self, a):
        off = self.image._offset(".data.rel.ro", a+8)
        return self.image.data[off:off+16]


def apply(body, va, fields, links):
    """R_X86_64_PC32, PLT32 and GOTPCREL. S + A - P, no other writes."""
    require([f[0] for f in links] == list(fields), "missing, repeated or shifted field")
    result = bytearray(body)
    for offset, kind, addend, dst in links:
        require(kind == fields[offset] and addend == -4 and result[offset:offset+4] == bytes(4),
                "RELA kind, addend or placeholder")
        struct.pack_into("<i", result, offset, dst + addend - (va + offset))
    return bytes(result)


def place(image, obj, source, zones):
    resolver = Resolver(image, source)
    placed = []
    for (va, size), symbol in zip(zones, ("accumulate", "collect_rows"), strict=True):
        (_, sec, start, n), = [x for x in obj.functions() if symbol in x[0]]
        require(size == n and start == 0 and not any(image.body(va, n)), "hidden FDE and compiler size")
        body, masks = obj.body(sec, start, n)
        fields, links = {}, []
        code = list(DIS.disasm(body, va))
        require(sum(i.size for i in code) == n, "object disassembly")
        for ins in code:
            if ins.mnemonic == "call" or any(op.type == cs.CS_OP_MEM and
                    op.mem.base == cs.x86.X86_REG_RIP for op in ins.operands):
                kind, dst = operand(ins)
                require(dst == ins.address + ins.size, "zero displacement")
                fields[dst - va - 4] = kind
        require([(k, 4) for k in fields] == list(masks), "compiler instruction fields")
        for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
            links.append((off, kind, add, resolver.resolve(obj, idx, kind)))
        linked = apply(body, va, fields, links)
        print("placed", hex(va), digest(linked), linked.hex())
        for j, (off, kind, add, dst) in enumerate(links):
            def changed(*args):
                return links[:j] + [args] + links[j+1:]
            for wrong in (links[:j] + links[j+1:], links[:j+1] + links[j:],
                          changed(off+1, kind, add, dst), changed(off, kind^1, add, dst),
                          changed(off, kind, add+1, dst)):
                try:
                    apply(body, va, fields, wrong)
                except ValueError:
                    continue
                raise ValueError("malformed RELA accepted")
            require(apply(body, va, fields, changed(off, kind, add, dst^1)) != linked, "shifted referent")
        print("RELA controls", len(links), "of each missing, duplicate, shifted, type, addend, referent")
        placed.append(linked)
    return placed, resolver.anchors
