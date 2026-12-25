"""Read the #115 image and the functions of the rebuilt relocatable objects."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from functions import SHA  # noqa: E402


class Image:
    def __init__(self):
        self.raw = raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if hashlib.sha256(raw).hexdigest() != SHA:
            raise ValueError("artifact digest")
        every = sections(raw)
        self.parts = [s for s in every if s["address"] and s["type"] != 8]
        self.ends = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
        by = {s["name"]: s for s in every}
        rela, names, text = by[".rela.dyn"], by[".dynsym"]["offset"], by[".dynstr"]["offset"]
        self.dynamic = {}
        for p in range(rela["offset"], rela["offset"] + rela["size"], 24):
            where, info, add = struct.unpack_from("<QQq", raw, p)
            if info & 0xFFFFFFFF == 8:
                self.dynamic[where] = add
            elif info & 0xFFFFFFFF == 6:
                at = text + struct.unpack_from("<I", raw, names + 24 * (info >> 32))[0]
                self.dynamic[where] = raw[at:raw.index(0, at)].decode()
        plt = by[".rela.plt"]
        self.jump_slots = {}
        for p in range(plt["offset"], plt["offset"] + plt["size"], 24):
            where, info, add = struct.unpack_from("<QQq", raw, p)
            if info & 0xFFFFFFFF == 7:
                at = text + struct.unpack_from("<I", raw, names + 24 * (info >> 32))[0]
                self.jump_slots[where] = raw[at:raw.index(0, at)].decode()

    def plt_target(self, stub):
        """Name of the import a .plt stub jumps through (jmp [rip+disp] into a JUMP_SLOT GOT entry)."""
        code = self.read(stub, 6)
        if code[:2] != b"\xff\x25":
            return None
        slot = stub + 6 + struct.unpack_from("<i", code, 2)[0]
        return self.jump_slots.get(slot)

    def read(self, va, size):
        for s in self.parts:
            if s["address"] <= va and va + size <= s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return self.raw[at:at + size]
        raise ValueError(f"unmapped {va:#x}")


def functions_in(raw, shared):
    """Yield (symbol, body, operands). PC32 operands carry the source bytes they refer to and a linked path;
    an operand into a section with relocations (a jump table) also carries them as (offset, addend, symbol) rows.

    ThinLTO leaves one copy of a constant and refers to it by name: shared collects the named constants.
    """
    at, count = struct.unpack_from("<Q", raw, 40)[0], struct.unpack_from("<H", raw, 60)[0]
    heads = [struct.unpack_from("<IIQQQQIIQQ", raw, at + 64 * i) for i in range(count)]
    names = [s["name"] for s in sections(raw)]
    relas = {h[7]: list(struct.iter_unpack("<QQq", raw[h[4]:h[4] + h[5]])) for h in heads if h[1] == 4}
    table = next(h for h in heads if h[1] == 2)
    text = heads[table[6]][4]
    syms = list(struct.iter_unpack("<IBBHQQ", raw[table[4]:table[4] + table[5]]))

    def label(s):
        return raw[text + s[0]:raw.index(0, text + s[0])].decode() or names[s[3]]

    def content(s):
        if not 0 < s[3] < count or heads[s[3]][1] != 1:
            return None
        base, size, path = heads[s[3]][4] + s[4], s[5] or heads[s[3]][9] or heads[s[3]][5] - s[4], None
        for off, info, add in relas.get(s[3], []):
            other = syms[info >> 32]
            if off == s[4] and size == 24 and 0 < other[3] < count:
                start = heads[other[3]][4] + other[4] + add
                path = raw[start:start + struct.unpack_from("<Q", raw, base + 8)[0]]
        return raw[base:base + size], path

    for s in syms:
        if s[0] and s[1] & 15 == 1 and 0 < s[3] < count:
            shared[label(s)] = content(s)
    for s in syms:
        if s[1] & 15 == 2 and 0 < s[3] < count and s[5]:
            rows = [(off - s[4], info & 0xFFFFFFFF, add, syms[info >> 32]) for off, info, add in relas.get(s[3], [])
                    if s[4] <= off < s[4] + s[5]]
            base = heads[s[3]][4] + s[4]
            yield label(s), raw[base:base + s[5]], [
                dict(offset=o, kind=k, addend=a, symbol=label(t), data=content(t) if k == 2 else None,
                     table=[(off, info & 0xFFFFFFFF, add, label(syms[info >> 32])) for off, info, add in
                            relas.get(t[3], [])] if k == 2 and t[1] & 15 == 3 else None)
                for o, k, a, t in sorted(rows, key=lambda r: r[0])]
