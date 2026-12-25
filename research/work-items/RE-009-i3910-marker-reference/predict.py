"""Predict the layout with all four executable ranges removed from every search.

The four root assignments and earlier *external* witness sites are inputs.
The reference classifier is deliberately run separately on the full image.
"""
from copy import copy
import struct

import capstone as cs

import refs
from refs import require

HUB, EVM, WRITE, CREATE = 0x1692CA0, 0x1692FF0, 0x1696B10, 0x1698C00
SIZES = {HUB: 841, EVM: 560, WRITE: 128, CREATE: 264}
SYMS = {
    HUB: "_ZN16checkpoint_probe6db_hub16checkpoint_shard",
    EVM: "_ZN16checkpoint_probe6db_hub14checkpoint_evm",
    WRITE: "_ZN16checkpoint_probe6db_hub12write_marker",
    CREATE: "_ZN16checkpoint_probe8rocks_db17create_checkpoint",
}


def hidden(image):
    sanitized = copy(image)
    data = bytearray(image.data)
    for start, size in SIZES.items():
        off = image._offset(".text", start)
        data[off:off + size] = b"\xcc" * size
    sanitized.data = bytes(data)
    sanitized._frames = {}
    return sanitized


def one(values):
    v, = set(values)
    return v


def roots(objects):
    found = {}
    names = {v: k for k, v in SYMS.items()}
    for obj in objects:
        for symbols, section, offset, size in obj.functions():
            for name in symbols:
                start = names.get(refs.plain(name))
                if start:
                    require(start not in found, "ambiguous Rust root")
                    found[start] = (obj, section, offset, size)
    require(found.keys() == SIZES.keys(), "missing Rust root")
    return found


def compile_fields(image, files, library):
    """Source symbols, relocation fields and possible next-instruction targets, before scoring."""
    node = refs.placer.Node(image, [(a, a + n) for a, n in SIZES.items()])
    build = refs.placer.Build([p.read_bytes() for p in files], library)
    engine = refs.deep.Placer(node, build)
    evidence = {}
    for start, (obj, sec, base, n) in sorted(roots(build.objects).items()):
        require(n == SIZES[start] and image.body(start, n) == b"\xcc" * n, "hidden caller")
        body, masks = obj.body(sec, base, n)
        engine.home = (obj, sec, base, start)
        fields = []
        for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
            if not base <= at < base + n:
                continue
            delta, ref = refs.compiled(engine, obj, index, add, engine.home)
            choices = sorted(v + 4 for v in engine.values(obj, kind, index, add))
            fields.append(dict(offset=at - base, kind=kind, addend=add, delta=delta,
                               compiled=ref, candidates=list(map(hex, choices))))
        require(masks == tuple((f["offset"], 4) for f in fields), "unexpected relocation")
        require(all(body[i:i + width] == bytes(width) for i, width in masks), "relocation data")
        evidence[hex(start)] = dict(object=body.hex(), fields=fields)
    return evidence


class Outside:
    """Decode only non-root instructions named in the disjoint witness packets."""

    def __init__(self, image):
        self.image = image
        self.node = refs.placer.Node(image, [(a, a + n) for a, n in SIZES.items()])
        self.log = {}
        self.cache = {}
        self.cs = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.cs.detail = True
        for a, n in SIZES.items():
            require(image.body(a, n) == b"\xcc" * n, "an input caller is visible")

    def edge(self, start, relative):
        address = start + relative
        if start not in self.cache:
            n = self.image.fdes[start]["end"] - start
            require(all(start + n <= a or start >= a + size for a, size in SIZES.items()),
                    "external witness intersects the measured windows")
            data = self.image.body(start, n)
            self.cache[start] = {a for a, _, _, _ in self.cs.disasm_lite(data, start)}
        require(address in self.cache[start], "witness boundary")
        ins = next(self.cs.disasm(self.image.body(address, 15), address, count=1))
        require((ins.disp_size == 4 and "rip" in ins.op_str and ins.disp_offset + 4 == ins.size)
                or (ins.imm_size == 4 and ins.mnemonic in ("call", "jmp")), "witness operand")
        to = address + ins.size + struct.unpack("<i", ins.bytes[-4:])[0]
        self.log[hex(address)] = [hex(start), ins.bytes.hex(), ins.mnemonic, ins.op_str, hex(to)]
        return to

    def read(self, section, addr, n):
        at = self.image._offset(section, addr)
        return self.image.data[at:at + n]

    def text(self, value):
        ro = self.image.secs[".rodata"]
        data = self.image.data[ro["offset"]:ro["offset"] + ro["size"]]
        require(data.count(value) == 1, f"unique literal {value!r}")
        return ro["address"] + data.index(value)

    def locations(self):
        pointer = self.text(b"db/src/db_hub.rs")
        candidates = {a for a, v in self.node.pointer.items() if v == pointer and
                      self.read(".data.rel.ro", a + 8, 8) == struct.pack("<Q", 16)}
        first = one(a for a in candidates if a + 24 in candidates and a + 48 in candidates)
        return [first, first + 24, first + 48]

    def assignments(self, evidence):
        # DB marker witnesses. The 0x1692ff0 witness in db-markers is excluded here.
        marker, caller, writer = one(
            tuple(self.edge(f, k) for k in offsets) for f, offsets in (
                (0x2AD7140, (0x2609, 0x261E, 0x2628)),
                (0x2CAD9B0, (0x381F, 0x382E, 0x3838)),
                (0x44681E0, (0x325, 0x334, 0x33E))))
        require(self.node.pointer[writer] == 0x1505A50 and
                self.node.pointer[caller] == self.text(b"base/src/fu.rs"), "marker writer")
        require(self.edge(0x38C2E00, 0x311) == HUB and
                self.node.pointer[self.edge(0x5A64AA0, 0x4B95)] == WRITE, "checkpoint users")
        require(marker == 0x1696B90, "marker renderer")
        fmt, display, separator, alloc = one(
            tuple(self.edge(0x44681E0, k + shift) for k in (0x137, 0x148, 0x154, 0x165))
            for shift in (0, 0x127))
        require(self.node.pointer[display] == 0x1696DB0 and self.node.pointer[alloc] == 0x141E3A0,
                "restore path pair")
        diagnostic = self.edge(0x15024A0, 0x198)
        require(self.read(".rodata", self.edge(diagnostic, 0x31), 13) == b"\x0censure_dirs ",
                "directory creation diagnostic")
        # Native receipt uses both equal home formatters. Choose the EVM open site,
        # a layout inference, and retain the other candidate as a negative control.
        home = self.edge(0x2AD7140, 0x2AD91B3 - 0x2AD7140)
        other = self.edge(0x2AD7140, 0x2AD9724 - 0x2AD7140)
        require(home != other and separator == self.edge(home, 0x71), "two receipt helpers")
        choices = next(f["candidates"] for f in evidence[hex(EVM)]["fields"] if f["offset"] == 0x1C)
        require(set(choices) == {hex(home), hex(other)}, "home formatter alternatives")
        # The single three-entry Location cluster is ordered as the Rust failures.
        directory, lookup, create = self.locations()
        debug = create + 24
        require(self.node.pointer[debug] == EVM + SIZES[EVM] and
                self.node.pointer[debug + 24] == 0x1457040, "adjacent anyhow Debug vtable")
        prop = b"rocksdb.size-all-mem-tables"
        error = self.text(prop) + len(prop)
        msg = next(f["compiled"]["data"] for f in evidence[hex(HUB)]["fields"]
                   if f["offset"] == 0x23C)
        require(self.read(".rodata", error, len(msg) // 2).hex() == msg, "adjacent panic template")
        # This sibling is not a measured caller. Its cold path identifies both
        # Once arguments, the callback table and the std::sync::once Location.
        cell, state, table, where, call = (self.edge(0x1696780, k) for k in (0x5F, 0x72, 0x79, 0x80, 0x91))
        require(cell + 24 == state == self.edge(0x1696780, 12) and self.node.pointer[call] == 0x5C87D50,
                "Once load and call")
        require(self.node.pointer[cell] == 0x1568DE0 and
                [self.node.pointer[table + k] for k in (24, 32)] == [0x1568980, 0x155FD80], "Once methods")
        require(self.read(".data", cell, 32) == bytes(24) + struct.pack("<Q", 3), "initial bytes")
        return {
            HUB: {
                0x11C: ("restore path pair", fmt), 0x163: ("root assignment", CREATE),
                0x187: ("Once sibling", state), 0x1E9: ("marker users", caller),
                0x230: ("directory diagnostic", diagnostic),
                0x23C: ("adjacent text", error), 0x243: ("adjacent vtable", debug),
                0x24A: ("location order", directory), 0x268: ("adjacent text", error),
                0x26F: ("adjacent vtable", debug), 0x276: ("location order", create),
                0x28F: ("Once sibling", cell), 0x2A5: ("Once sibling", state),
                0x2AC: ("Once sibling", table), 0x2B3: ("Once sibling", where),
                0x2CF: ("location order", lookup),
            },
            EVM: {
                0x1C: ("receipt copy", home), 0x6E: ("Once sibling", state),
                0x145: ("receipt copy", home), 0x15F: ("root assignment", HUB),
                0x1A6: ("Once sibling", cell), 0x1BC: ("Once sibling", state),
                0x1C3: ("Once sibling", table), 0x1CA: ("Once sibling", where),
            },
            WRITE: {0x24: ("marker users", caller)}, CREATE: {},
        }


def predict(image, evidence):
    outside = Outside(image)
    assignments = outside.assignments(evidence)
    result = {}
    for start, size in SIZES.items():
        src = evidence[hex(start)]
        body, rows = bytearray.fromhex(src["object"]), []
        require(len(body) == size, "root size")
        for f in src["fields"]:
            at = f["offset"]
            values = [int(v, 16) for v in f["candidates"]]
            require(values == sorted(set(values)), "duplicated candidate")
            if at in assignments[start]:
                rule, destination = assignments[start][at]
                require(not values or destination in values, "rejected alternative")
            else:
                rule, destination = "unique", one(values)
            require(body[at:at+4] == bytes(4), "initial compiler displacement")
            body[at:at+4] = struct.pack("<i", destination - (start + at + 4))
            rows.append(dict(offset=at, rule=rule, destination=hex(destination)))
        result[hex(start)] = dict(fields=rows, placed=body.hex())
    return {"roots": result, "witnesses": outside.log}
