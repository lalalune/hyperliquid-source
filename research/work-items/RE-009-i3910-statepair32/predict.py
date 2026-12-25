"""Predict both Info API writers with neither subject body available."""

import json
import struct
from collections import Counter

import image
from image import Image, apply, body, datum
from objects import i32, one, require

from compiler import SPECIAL, check_graph, digest

PAIRS = (0x26A5890, 0x26A5F70)
SIZE = 1752
PRODUCERS = "RE-015-node115-info-api-identity-batch-2"
BOOKS = "RE-006-i3921-l4-snapshot-serialize"
RMP = "RE-002-i3929-rmp-seq-layouts"
CLOSURES = "RE-009-node115-abci-state-writer-copies"
PARENT = "RE-009-node115-checkpoint-parent"
WRITE = "RE-009-i3910-db-publish"
ALLOC = "RE-002-node115-jemalloc-source-link"
SHAPES = {
    PRODUCERS: ("records.json", "bodies.bin"),
    BOOKS: ("records.json", "bodies.bin"),
    RMP: ("records.json", "bodies.bin"),
    CLOSURES: ("compiled.json", "bodies.bin"),
    PARENT: ("records.json", "rebuilt.hex"),
    WRITE: ("records.json", "rebuilt.bin"),
    ALLOC: ("linked-comparison.json", "linked-code.bin"),
}


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def gaps(obj, raw):
    src = body(obj)
    require(len(raw) == len(src), "body size " + obj["symbol"])
    fields = {i for o, _, _, _ in obj["fields"] for i in range(o, o + 4)}
    return sum(a != b and i not in fields for i, (a, b) in enumerate(zip(src, raw)))


def instructions(n, obj, pc, raw):
    """Require the compiler's four-byte fields to be entire PC-relative operands."""
    refs = {}
    end = pc + len(raw)
    cursor = pc
    for ins in n.cs.disasm(raw, pc):
        require(ins.address == cursor, "linear disassembly")
        cursor += ins.size
        offset = None
        if ins.disp_size == 4 and "rip" in ins.op_str:
            offset = ins.disp_offset
        if ins.mnemonic in ("call", "jmp") and ins.imm_size == 4:
            offset = ins.imm_offset
        if offset is None:
            continue
        require(ins.size == offset + 4, "relocation tail")
        dest = cursor + i32(ins.bytes, offset)
        if pc <= dest < end:
            continue
        refs[ins.address - pc + offset] = [hex(ins.address), ins.mnemonic, ins.bytes.hex(), dest]
    require(cursor == end and set(refs) == {o for o, *_ in obj["fields"]}, "instruction coverage")
    for off, kind, add, _ in obj["fields"]:
        _, mnemonic, _, target = refs[off]
        require(add == -4 and (kind == 2 and mnemonic == "lea"
                               or kind == 4 and mnemonic in ("call", "jmp")
                               or kind == 9 and target in n.dyn), "operand encoding " + hex(off))
    return refs


class Blind(Image):
    def __init__(self, path, root, pair, fill):
        image.WINDOWS = {pc: ("writer", SIZE, 0, 0) for pc in PAIRS}
        with path.open("rb") as stream:
            super().__init__(stream)
        self.root = root
        self.trace, self.inputs, self.files = {}, {}, {}
        # Read only the next record to predict the unwind layout. Remove both
        # subject entries from the lookup index before looking at any caller.
        next_pc = min(p for p in self.index if p > PAIRS[-1])
        top, adjacent = self.fde(next_pc)
        self.next_pc = next_pc
        self.cie_at = top + 4 - i32(adjacent, 4)
        require(adjacent[16] == 4, "neighbor LSDA pointer")
        self.top = top, top + 17 + i32(adjacent, 17)
        self.stride = tuple(len(bytes.fromhex(pair[k])) for k in ("fde", "lsda"))
        require(self.stride == (84, 80), "writer frame sizes")
        for pc in PAIRS:
            del self.index[pc]
        for part, pos, size in [(".text", p, SIZE) for p in PAIRS] + [
            (name, here - 2 * stride, 2 * stride)
            for name, here, stride in zip((".eh_frame", ".gcc_except_table"),
                                           self.top, self.stride, strict=True)
        ]:
            base, data = self.parts[part]
            section = bytearray(data)
            section[pos - base:pos - base + size] = bytes([fill]) * size
            self.parts[part] = base, bytes(section)
        # Do not keep an alternate copy of either FDE address from the header.
        del self.parts[".eh_frame_hdr"]

    def frames(self, obj):
        at, ls = self.top
        c = self.cie_at
        slot = one(k for k, v in self.dyn.items() if v == 0x5CAD7B0)
        cie = bytearray.fromhex(obj["cie"])
        struct.pack_into("<i", cie, 19, slot - c - 19)
        require(self.read(c, len(cie), ".eh_frame") == cie, "shared CIE")
        out = {}
        for p in reversed(PAIRS):
            at -= self.stride[0]
            ls -= self.stride[1]
            f = bytearray.fromhex(obj["fde"])
            require((i32(f, 0), i32(f, 12), f[16]) == (len(f) - 4, SIZE, 4), "FDE shape")
            struct.pack_into("<ii", f, 4, at + 4 - c, p - at - 8)
            struct.pack_into("<i", f, 17, ls - at - 17)
            out[p] = dict(fde=at, lsda=ls, cie=c, personality_cell=slot, fde_bytes=f.hex(),
                          lsda_bytes=obj["lsda"], cie_bytes=cie.hex())
        # Independent bracket from the preceding writer. Its omitted type
        # and LPStart headers and 1-byte call-site length bound a cleanup table.
        before = max(p for p in self.index if p < PAIRS[0])
        pred_at, pred = self.fde(before)
        require(pred_at + len(pred) == at and pred_at + 4 - i32(pred, 4) == c and pred[16] == 4,
                "predecessor frame bracket")
        lsda = pred_at + 17 + i32(pred, 17)
        prev = self.read(lsda, ls - lsda, ".gcc_except_table")
        require(prev[:3] == b"\xff\xff\x01" and prev[3] < 128 and
                (4 + prev[3] + 3) & ~3 == len(prev) and not any(prev[4 + prev[3]:]),
                "predecessor cleanup-table bracket")
        self.brackets = dict(previous=before, previous_fde=pred_at, previous_lsda=lsda,
                             next=self.next_pc, next_fde=self.top[0], next_lsda=self.top[1])
        return out

    def archive(self, key):
        if key not in self.files:
            paths = [self.root / key / v for v in SHAPES[key]]
            self.inputs.update({str(p.relative_to(self.root)): digest(p.read_bytes()) for p in paths})
            records = json.loads(paths[0].read_text())["records"]
            binary = paths[1].read_bytes()
            if paths[1].suffix == ".hex":
                binary = bytes.fromhex(binary.decode())
            self.files[key] = {number(x["start"]): x for x in records}, binary
        return self.files[key]

    def witness(self, key, pc):
        require(pc not in PAIRS, "no prior subject row")
        rows, blob = self.archive(key)
        x = rows[pc]
        offset = x["source_offset"] if "source_offset" in x else x["offset"]
        size = number(x["end"]) - pc
        src = blob[offset:offset + size]
        require(digest(src) == x.get("source_body_sha256", x.get("sha256")), "prior compiler hash")
        relocations = [[f["offset"], f.get("kind", f.get("type")), f["addend"], f.get("symbol")]
                       for f in x.get("relocations", ())]
        obj = dict(body=src.hex(), fields=relocations, symbol=x.get("symbol", key))
        raw = self.text(pc)
        require(not gaps(obj, raw), "prior body comparison " + hex(pc))
        self.trace[hex(pc)] = dict(packet=key, offset=offset, size=size, fields=len(relocations),
                                   compiler_sha256=digest(src), target_sha256=digest(raw))
        if key == ALLOC:
            require(src == raw, "linked allocator")
        return obj

    def location(self, at):
        ptr = self.dyn[at]
        size, line, col = struct.unpack("<QII", self.read(at + 8, 16, ".data.rel.ro"))
        return self.read(ptr, size), line, col

    def producers(self):
        rows, _ = self.archive(PRODUCERS)
        seen, sites, partners = {}, [], {}
        for pc in sorted(rows):
            obj = self.witness(PRODUCERS, pc)
            require(len(body(obj)) == 2099, "save_orders size")
            for where, col in [(0x45E, 80), (0x530, 45)]:
                loc = self.ref(pc, where)
                require(self.location(loc) == (b"info_server/src/save_l4_snapshots.rs", 51, col),
                        "Info API location")
            a, b = self.ref(pc, 0x46A), self.ref(pc, 0x53F)
            require(a in PAIRS and {0x46B, 0x540} <= {o for o, k, _, _ in obj["fields"] if k == 4},
                    "writer call instructions")
            adapter = {self.ref(pc, i) for i in (0x1D7, 0x1F2, 0x286)}
            row = one(adapter)
            width = {609: 168, 421: 176}[len(self.text(row))]
            info = dict(paired=a, plain=b, order_bytes=width, adapter=row, insert=self.ref(pc, 0x363))
            require(partners.setdefault(a, info) == info, "disagreeing caller partners")
            seen[hex(pc)] = info
            sites.append(hex(pc + 0x46A))
        require(len(rows) == 4 and len(set(x["plain"] for x in partners.values())) == 2 and
                {x["order_bytes"] for x in partners.values()} == {168, 176}, "two caller families")
        found = self.incoming(PAIRS)
        require(sorted(x for group in found.values() for x in group) == sorted(sites)
                and all(len(v) == 2 for v in found.values()), "unexpected visible inbound references")
        return seen, partners


def data_check(n, obj, values):
    info = {}
    for off in (263, 430):
        expected = datum(obj, off)
        dest = values[off]
        matches = n.literals(expected)
        require(n.read(dest, len(expected)) == expected and dest in matches, "literal content")
        info[hex(off)] = dict(address=dest, data=expected.hex(),
                              nonoverlapping_occurrences=len(matches))
    loc = values[1668]
    path, line, col = n.location(loc)
    require(path.endswith(b"/serde_json/src/ser.rs") and (line, col) == (1989, 9)
            and datum(obj, 1668)[16:] == struct.pack("<II", line, col), "source location")
    aliases = [k for k, v in n.dyn.items() if v == n.dyn[loc] and
               n.read(k + 8, 16, ".data.rel.ro") == n.read(loc + 8, 16, ".data.rel.ro")]
    info[hex(1668)] = dict(address=loc, relative_pointer=n.dyn[loc], path_sha256=digest(path),
                           length=len(path), suffix="serde_json/src/ser.rs", line=line,
                           column=col, same_pointer_records=sorted(aliases))
    return info


def relationships(n, objs):
    shapes, vals = {}, {}
    for key in ("pair80", "plain80", "named80", "plain96", "named96"):
        obj = objs[key]
        group = sorted(n.matches(obj))
        require(len(group) == (2 if key.endswith("96") else 1), "disjoint census " + key)
        shapes[key] = group
        for pc in group:
            a = n.disjoint_fields(obj, pc)
            refs = instructions(n, obj, pc, n.text(pc))
            require(a == {o: v[3] for o, v in refs.items()}, "disjoint operand validation")
            vals[pc] = a
    control, plain, named = [one(shapes[k + "80"]) for k in ("pair", "plain", "named")]
    require(vals[control][322] == named and vals[control][928] == vals[plain][677] and
            vals[named][627] == vals[plain][1002], "80-byte held-in control")
    return shapes, vals, control


def predict(n, objs):
    check_graph(objs)
    pair = objs["pair96"]
    frames = n.frames(pair)
    callers, partners = n.producers()
    shapes, vals, control = relationships(n, objs)
    constants = data_check(n, pair, vals[control])
    mapping, placed = {}, {}
    for pc, peer in partners.items():
        plain = peer["plain"]
        require(plain in shapes["plain96"], "wrong plain writer")
        json_pc, rmp_pc = vals[plain][677], vals[plain][1002]
        named = one(p for p in shapes["named96"] if vals[p][627] == rmp_pc)
        bases = dict(vals[control])
        bases.update({322: named, 928: json_pc})
        # Shared symbols in the unpaired writer supply a second local check.
        shared = {s: vals[plain][o] for o, _, _, s in objs["plain96"]["fields"]}
        for o, _, _, sym in pair["fields"]:
            if sym in shared:
                require(shared[sym] == bases[o], "peer transfer " + str(o))
        fields = list(bases.values())
        out = apply(pair, pc, fields)
        decoded = instructions(n, pair, pc, out)
        require([item[3] for item in decoded.values()] == fields, "predicted instruction operands")
        keys = Counter("named" if o == 322 else "json" if o == 928 else "sibling" for o in bases)
        require(keys == {"named": 1, "json": 1, "sibling": 28}, "coverage")
        mapping[pc] = dict(plain=plain, named=named, json=json_pc, rmp=rmp_pc, control=control,
                           order_bytes=peer["order_bytes"], frame=frames[pc], bases=bases,
                           instructions=decoded, predicted_sha256=digest(out))
        placed[pc] = out
    require({o for o in vals[control] if len({v["bases"][o] for v in mapping.values()}) == 2}
            == SPECIAL, "distinguishing operands")
    return dict(producers=callers, shapes=shapes, disjoint={hex(p): v for p, v in vals.items()},
                constants=constants, predictions=mapping, brackets=n.brackets, edges=n.edges.copy()), placed
