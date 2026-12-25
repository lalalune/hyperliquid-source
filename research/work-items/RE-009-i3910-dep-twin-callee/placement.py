"""Recover the EVM row collector's references with the entire function withheld."""
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
import re
import struct

import capstone
from unwind_compare_115 import require

ROOT, PARENT = 0x2BACAD0, 0x23B0180
TWIN_ROOT, TWIN_PARENT, TWIN = 0x57C42D0, 0x5162610, 0x5B722C0
LEFT, RIGHT = 0x236FF70, 0x23703E0
SIBLING_FIELDS = (0x2E, 0x58, 0x6E, 0x7A, 0x8A, 0x95, 0xF8, 0x10E, 0x116, 0x11C)


def digest(blob):
    return sha256(blob).hexdigest()


def unique(xs, what):
    values = list(xs)
    require(len(values) == 1, f"{what} requires one candidate, found {len(values)}")
    return values[0]


def rel32(body, owner, off):
    return owner + off + 4 + struct.unpack_from("<i", body, off)[0]


def collector(image):
    """Starting address obtained only from its surrounding EVM callers."""
    def direct(start, size, off):
        require(image.fdes[start]["end"] == start + size, "caller extent")
        body = image.body(start, size)
        require(body[off - 1] == 0xE8, "caller opcode")
        if size == 322:
            require(body[0x83:0x88] == b"\xba\x02\x00\x00\x00", "Some(EvmState)")
        return rel32(body, start, off)
    require(direct(ROOT, 322, 0x89) == PARENT, "parent")
    require(direct(TWIN_ROOT, 322, 0x89) == TWIN_PARENT, "sibling parent")
    require(direct(TWIN_PARENT, 370, 0x14) == TWIN, "sibling collector")
    return direct(PARENT, 370, 0x14)


class Visible:
    """No access to the measured code, FDE, exception table, header or report."""
    def __init__(self, image, start, size):
        t = image.secs[".text"]
        self.base = t["address"]
        left, right = start - self.base, start + size - self.base
        require(0 < left < right < t["size"], "collector extent")
        pos = t["offset"]
        self.code = (image.data[pos:pos + left] + b"\xcc" * size +
                     image.data[pos + right:pos + t["size"]])
        self.ends = {a: f["end"] for a, f in image.fdes.items()
                     if f["end"] <= start or a >= start + size}
        self.order = sorted(self.ends)
        self.slots = image.slots
        r = image.secs[".rodata"]
        self.robase = r["address"]
        self.rodata = image.data[r["offset"]:r["offset"] + r["size"]]

    def body(self, a):
        return self.code[a - self.base:self.ends[a] - self.base]

    def edge(self, a, off):
        return rel32(self.body(a), a, off)

    def data(self, a, n):
        pos = a - self.robase
        require(0 <= pos <= len(self.rodata) - n, "literal extent")
        return self.rodata[pos:pos + n]

    def inbound(self, candidates):
        """One disjoint incoming edge suffices to exclude a locally used copy."""
        hits = defaultdict(list)
        keys = set(candidates)
        for slot, dst in self.slots.items():
            if dst.startswith("0x") and int(dst, 16) in keys:
                hits[int(dst, 16)].append(["RELA", slot])
        # Try each possible displacement, including overlapping opcode starts.
        # Decode from the containing FDE before accepting a call, jump or LEA.
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        opcodes = br"(?=([\xe8\xe9]|\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]))"
        for match in re.finditer(opcodes, self.code):
            j = match.end(1)
            if j + 4 > len(self.code):
                continue
            dst = rel32(self.code, self.base, j)
            if dst not in keys:
                continue
            end = self.base + j + 4
            i = bisect_right(self.order, end - 1) - 1
            if i < 0:
                continue
            owner = self.order[i]
            if self.ends[owner] < end:
                continue
            for pc, size, op, operands in decoder.disasm_lite(self.body(owner), owner):
                if pc + size < end:
                    continue
                if pc + size == end and ((op in ("call", "jmp") and size == 5)
                                         or (op == "lea" and "rip" in operands)):
                    hits[dst].append([op, owner, pc - owner])
                break
        return {a: sorted(hits[a]) for a in sorted(keys)}


def unwind_plt(image):
    dyn = list(image._symtab(".dynsym", ".dynstr"))
    s = image.secs[".rela.plt"]
    rel = struct.iter_unpack("<QQq", image.data[s["offset"]:s["offset"] + s["size"]])
    j, slot = unique(((j, key) for j, (key, info, add) in enumerate(rel)
                      if info & 0xffffffff == 7 and add == 0 and dyn[info >> 32][0] == "_Unwind_Resume"),
                     "unwind JUMP_SLOT")
    stub = image.secs[".plt"]["address"] + 16 * (j + 1)
    off = image._offset(".plt", stub)
    data = image.data[off:off + 16]
    require(data[:2] == b"\xff\x25" and rel32(data, stub, 2) == slot, "PLT stub")
    return stub


def bind(function, start, addresses):
    body = bytearray.fromhex(function["raw"])
    end = 0
    require(len(function["fields"]) == len(addresses), "missing or extra field")
    for (off, kind, add, _), addr in zip(function["fields"], addresses, strict=True):
        require(kind in (2, 4, 9) and add == -4, "RELA form")
        require(end <= off and body[off:off + 4] == bytes(4), "missing zero placeholder")
        struct.pack_into("<i", body, off, addr + add - start - off)
        end = off + 4
    return bytes(body)


def copies(view, function, anchor):
    """Compare complete FDEs against the compiler object with all roles placed."""
    refs = [view.edge(anchor, f[0]) for f in function["fields"]]
    size = len(function["raw"]) // 2
    matches = [a for a in view.order if view.ends[a] - a == size
               and bind(function, a, refs) == view.body(a)]
    require(anchor in matches, "helper anchor")
    return matches, refs


def unused(group, witnesses):
    return unique((x for x in group if not witnesses[x]), "unused copy")


def predict(view, compiler, start, resume):
    subject, twin = compiler["collector"], compiler["from_iter"]
    require(tuple(f[0] for f in twin["fields"]) == SIBLING_FIELDS, "sibling fields")
    require(len(twin["fields"]) == len(subject["fields"]) == 10, "role count")
    roles = ("_rjem_malloc", "7Display3fmt", "RocksDbShard", "anon.", "format_inner",
             "OwnedDbDir3new", "handle_error", "drop_in_place", "_Unwind_Resume", "panic_in_cleanup")
    kinds = (9, 2, 9, 2, 9, 9, 9, 4, 4, 9)
    for f in (subject, twin):
        for (_, kind, add, symbol), k, role in zip(f["fields"], kinds, roles, strict=True):
            require((kind, add) == (k, -4) and role in symbol, "relocation role")
        require("6String" in f["fields"][1][3] and "OwnedDbDir" in f["fields"][7][3], "local types")
    shared = [view.edge(TWIN, off) for off in SIBLING_FIELDS]
    require(bind(twin, TWIN, shared) == view.body(TWIN), "independent standard collector")
    require(view.data(shared[3], 5) == bytes.fromhex(compiler["template"]) == b"\xc0\x01/\xc0\x00",
            "format template")
    require(shared[8] == resume, "unwind role")
    # Validate the ELF slots and spelling independently of historical alias labels.
    got = {i: int(view.slots[shared[i]], 16) for i, k in enumerate(kinds) if k == 9}
    require(got[2] == 0x1696DB0 and got[5] == 0x16961B0, "directory family")
    for off, text in [(0x12, b"Rpc"), (0x27, b"Exchange"), (0x3C, b"EvmState")]:
        require(view.data(view.edge(got[2], off), len(text)) == text, "shard spelling")
    strings, fmt = copies(view, compiler["display"], shared[1])
    vectors, release = copies(view, compiler["drop"], shared[7])
    require(len(fmt) == 1 and "Formatter3pad" in compiler["display"]["fields"][0][3], "String::fmt")
    require(view.slots[fmt[0]] == "0x167fa70", "formatter pad")
    require(len(release) == 5 and view.slots[release[0]] == "0x1697d00", "directory drop")
    require(release[1] == release[2] and release[3:] == shared[8:], "deallocation and unwind roles")
    witnesses = view.inbound(strings + vectors + [PARENT, start])
    require(witnesses[start] == [["call", PARENT, 0x13]], "unique observed collector caller")
    require(witnesses[PARENT] == [["call", ROOT, 0x88]], "unique observed map caller")
    refs = shared.copy()
    refs[1] = unused(strings, witnesses)
    refs[7] = unused(vectors, witnesses)
    observations = dict(parent=PARENT, root=ROOT, sibling=TWIN, roles=list(roles),
                        sibling_operands=shared, slots=got, formatter_refs=fmt, drop_refs=release,
                        formatters=strings, directory_vectors=vectors,
                        inbound={hex(a): v for a, v in witnesses.items()})
    return refs, observations
