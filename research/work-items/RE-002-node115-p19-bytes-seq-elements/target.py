"""Node 115 image access and constant-operand checks for census.py."""
import hashlib, re, struct
from pathlib import Path
from elf_index import sections
from fde_extents import fde_extents
from objects import demangle, strip
ROOT = Path(__file__).resolve().parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class Target:
    def __init__(self):
        self.d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert hashlib.sha256(self.d).hexdigest() == SHA, "wrong target"
        self.s = [x for x in sections(self.d) if x["address"] and x["type"] != 8]
        self.fde = dict((f["start"], f["end"]) for f in fde_extents(self.d)[1] if f["section"] == ".text")
        self.ptr = {}
        r = next(x for x in self.s if x["name"] == ".rela.dyn")
        for p in range(r["offset"], r["offset"] + r["size"], 24):
            va, info, add = struct.unpack_from("<QQq", self.d, p)
            if info & 0xffffffff == 8:
                self.ptr[va] = add

    def at(self, va, n):
        for x in self.s:
            if x["address"] <= va and va + n <= x["address"] + x["size"]:
                o = x["offset"] + va - x["address"]
                return self.d[o:o + n]
        return b""

    def location(self, va):
        """A core::panic::Location record: path, line, column."""
        raw = self.at(va, 24)
        if len(raw) < 24 or va not in self.ptr:
            return None
        n, line, col = struct.unpack_from("<QII", raw, 8)
        return (self.at(self.ptr[va], n).decode("utf8", "replace"), line, col) if 0 < n < 300 else None


def tail(path):
    return path.split("/src/")[-1]


def operands(t, ob, rels, va):
    """(rows, None) describing each reference of a match, or (None, reason) when a constant contradicts the target."""
    out = []
    for o, kind, s, add in rels:
        nm, typ, sx, val, size = ob.sym[s]
        dest = va + o - add + struct.unpack("<i", t.at(va + o, 4))[0]
        row = dict(offset=o, destination=dest)
        if 0 < sx < len(ob.sh) and not ob.code(sx):
            sh, raw = ob.sh[sx], ob.sec(sx)
            whole = sh[9] if sh[2] & 0x10 else 0
            n = size or whole
            if typ == 3:
                val, n = add + 4, whole
                dest += val
                row["destination"] = dest
                if any(r[0] == val for r in ob.rel.get(sx, [])):
                    n = 24  # a section-relative pointer record: checked below as a panic Location
            ptrs = [r for r in ob.rel.get(sx, []) if val <= r[0] < val + n]
            if ptrs and n == 24:
                length, line, col = struct.unpack_from("<QII", raw, val + 8)
                q = ob.sym[ptrs[0][2]]
                path = ob.sec(q[2])[q[3] + ptrs[0][3]:][:length].decode()
                loc = t.location(dest)
                if not loc or loc[1:] != (line, col) or tail(loc[0]) != tail(path):
                    return None, f"panic location {loc} against {path}:{line}:{col}"
                row["location"] = list(loc)
            elif ptrs and n == 32 and all(r[0] - val in (0, 0x18) for r in ptrs) and any(r[0] - val == 0x18 for r in ptrs):
                # a trait-object vtable: drop, size, align, method; pointer slots must be RELATIVE in the target,
                # every other byte equal. census.py checks the method (expecting) by the text it writes.
                slots = sorted(r[0] - val for r in ptrs)
                got = t.at(dest, n)
                if any(dest + k not in t.ptr for k in slots) or any(raw[val + i] != got[i] for i in range(n) if not any(k <= i < k + 8 for k in slots)):
                    return None, "vtable layout against target"
                row["vtable"] = dict(slots=slots, pointers=[t.ptr[dest + k] for k in slots], data=got.hex())
            elif ptrs or not n:
                return None, "unchecked data reference"
            else:
                if raw[val:val + n] != t.at(dest, n):
                    return None, f"constant {raw[val:val + n][:40]!r} against {t.at(dest, n)[:40]!r}"
                row["constant"] = raw[val:val + n].decode("latin1")
        else:
            if kind in (9, 41, 42):
                row["slot"] = dest
                row["destination"] = t.ptr.get(dest)
            row["role"] = re.sub(r"::h[0-9a-f]{16}$", "", demangle(strip(nm)))[:160] if nm else "section symbol"
        out.append(row)
    return out, None
