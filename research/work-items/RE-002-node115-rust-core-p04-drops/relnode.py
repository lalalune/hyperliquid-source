"""Node 115 image and label-free resolution of relocation fields against node memory."""
import bisect, collections, re, struct, sys
from pathlib import Path
_R = Path(__file__).resolve().parents[3]
ROOT = _R if (_R / "tools/byte_progress.py").exists() else Path.cwd(); sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, relaxation_bytes
from elf_index import sections
from fde_extents import fde_extents
from relobj import demangle

class Node:
    def __init__(self):
        self.d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.secs = [s for s in sections(self.d) if s["address"]]; self.by = {s["name"]: s for s in self.secs}
        self.rng = sorted((s["address"], s["address"] + s["size"], s["offset"], s["type"]) for s in self.secs if not s["flags"] & 0x400)
        self.fde = {f["start"]: f["end"] for f in fde_extents(self.d)[1] if f["section"] == ".text"}
        self.ptr = {}; self.imp = {}; dyn = self.by[".dynsym"]; ds = self.by[".dynstr"]
        for rn in (".rela.dyn", ".rela.plt"):
            s = self.by.get(rn)
            for p in range(s["offset"], s["offset"] + s["size"], 24) if s else ():
                va, i, a = struct.unpack_from("<QQq", self.d, p)
                if i & 0xffffffff == 8: self.ptr[va] = a
                else:
                    o = ds["offset"] + struct.unpack_from("<I", self.d, dyn["offset"] + 24 * (i >> 32))[0]
                    self.imp[va] = self.d[o:self.d.index(b"\0", o)].decode()

        self.alloc = {}
        from byte_progress import load_registry
        for w in load_registry(ROOT)["windows"]:
            m = re.search(r"(_rjem_\w+)", w["label"]) if w["target"] == "node115" and w.get("dependency") == "native-libraries" else None
            if m: self.alloc[w["start"]] = m.group(1)

    def at(self, va, n):
        i = bisect.bisect_right(self.rng, (va, 1 << 62, 0, 0)) - 1
        if i < 0 or n < 0 or va + n > self.rng[i][1]: return None
        a, _, o, t = self.rng[i]
        return b"\0" * n if t == 8 else self.d[o + va - a:o + va - a + n]

    def plt(self, va):
        b = self.at(va, 16)
        for k in (0, 4) if b else ():
            if b[k:k + 2] == b"\xff\x25": return self.imp.get(va + k + 6 + struct.unpack_from("<i", b, k + 2)[0])

class Linker:
    def __init__(self, node, objs, canon=lambda d: d):
        self.canon = canon; self.builds = {}  # every compiled body of one function, over all builds of the harness
        self.ctx = {}  # (object, code section) of the function under comparison: its section start in node memory
        self.n = node; self.glob = {}; self.memo = {}; self.fn = {}; self.bysec = collections.defaultdict(list)
        for ob in objs:
            for k, (nm, t, sx, v, sz) in enumerate(ob.sym):
                if t in (1, 2) and sz and 0 < sx < len(ob.sh): self.bysec[(id(ob), sx)].append(k)
                if nm and 0 < sx < len(ob.sh) and t in (1, 2): self.glob.setdefault(nm, []).append((ob, k))
            for k, nm, b, r in ob.funcs():
                self.fn[(id(ob), k)] = (b, r)
                same = self.builds.setdefault(self.canon(demangle(nm)), {})
                same.setdefault((b, tuple((x[0], x[1], x[3]) for x in r)), (b, r))

    def fields(self, body, rels, va):
        """(rows, None) when all bytes outside relocation fields agree, else (None, reason)."""
        tgt = self.n.at(va, len(body)); rows = []; mask = set(); tls = set()
        for o, t, s, a in rels:
            if t not in (2, 4, 9, 19, 22, 23, 41, 42): return None, f"reloc type {t}"
            if t in (19, 22, 23):
                row = {"offset": o, "width": 4, "kind": t, "addend": a}; fld = set(range(o, o + 4))
                if t != 23:
                    for nm in TLS_RELAXATIONS:
                        x = relaxation_bytes(body, tgt, o, t, nm)
                        if x is not None: row["relaxation"] = nm; fld |= x; break
                    else: return None, "unsupported TLS form"
                at = o + 8 if t == 19 else o
                rows.append((row, s, ("tls", struct.unpack_from("<i", tgt, at)[0] - (a if t == 23 else a + 4)), False)); mask |= fld; tls.add(o + 8 if t == 19 else -1)
                continue
            if t == 4 and o in tls:
                rows.append(({"offset": o, "width": 4, "kind": t, "addend": a}, s, ("tls", None), False)); mask |= set(range(o, o + 4)); continue
            row = {"offset": o, "width": 4, "kind": t, "addend": a}; fld = set(range(o, o + 4))
            if t in (41, 42) and o >= 2 and body[o - 2:o] != tgt[o - 2:o]:
                for nm in RELAXATIONS:
                    x = relaxation_bytes(body, tgt, o, t, nm)
                    if x is not None: row["relaxation"] = nm; fld |= x; break
                else: return None, "unsupported relaxed opcode"
            dest = va + o - a + struct.unpack_from("<i", tgt, o)[0]
            rows.append((row, s, dest, t in (9, 41, 42) and "relaxation" not in row)); mask |= fld
        bad = sum(1 for i in range(len(body)) if body[i] != tgt[i] and i not in mask)
        return (rows, None) if not bad else (None, f"{bad} bytes differ")

    def resolve(self, ob, s, dest, slot, depth=0, addend=None):
        nm, t, sx, val, size = ob.sym[s]
        if isinstance(dest, tuple): return "unverified", f"thread-local {nm[:80]} at {dest[1]}"
        if t == 3 and addend is not None and not slot:
            off = addend + 4; dest += off
            for k in self.bysec.get((id(ob), sx), ()):
                if ob.sym[k][3] == off: s = k; nm, t, sx, val, size = ob.sym[s]; break
            else:
                if ob.code(sx): return "unverified", "section offset in code"
                if not 0 <= off <= len(ob.sec(sx)): return "unverified", "section offset with trailing immediate"
                val, size = off, 0
                if ob.sh[sx][2] & 0x10: size = ob.sh[sx][9]
        if slot:
            if dest in self.n.imp:
                i = self.n.imp[dest]; return ("equal", "import " + i) if i == nm.split("@")[0] else ("differs", f"import {i} vs {nm[:70]}")
            if dest not in self.n.ptr: return "unverified", "slot without relocation"
            dest = self.n.ptr[dest]
        if nm.startswith("_rjem_"):
            want = nm.replace("_rjem_je_", "_rjem_")
            return ("equal", "allocator " + want) if self.n.alloc.get(dest) == want else ("differs", f"allocator {want} vs {self.n.alloc.get(dest)}")
        if not 0 < sx < len(ob.sh):
            if nm in self.glob:
                out = None
                for ob2, s2 in self.glob[nm]:
                    r = self.resolve(ob2, s2, dest, False, depth)
                    if out is None or r[0] == "equal": out = r
                    if r[0] == "equal": break
                return out
            else:
                p = self.n.plt(dest)
                if p: return ("equal", "plt " + p) if p == nm else ("differs", f"plt {p} vs {nm[:70]}")
                return "unverified", "undefined " + nm[:90]
        if not ob.code(sx): return self.data(ob, sx, val, size, dest, depth, s)
        if t == 3 or (id(ob), s) not in self.fn: return "unverified", "unsized code symbol"
        if dest not in self.n.fde: return "unverified", "no FDE at destination"
        key = (id(ob), s, dest)
        if key not in self.memo:
            b, r = self.fn[(id(ob), s)]; d = demangle(nm)[:90]; n = self.n.fde[dest] - dest
            for b2, r2 in self.builds[self.canon(demangle(nm))].values():
                if b2 is not b and len(b2) == n and self.fields(b2, r2, dest)[0] is not None: b, r = b2, r2; break
            if n != len(b): self.memo[key] = ("differs", f"callee {d}: length {n} vs {len(b)}")
            else:
                rows, why = self.fields(b, r, dest)
                self.memo[key] = ("equal", "callee " + d) if rows is not None else ("differs", f"callee {d}: {why}")
        return self.memo[key]

    def data(self, ob, sx, val, size, dest, depth, s):
        if ob.sh[sx][2] & 0x400: return "unverified", "tls"
        if ob.sh[sx][1] == 8:
            z = next((x for x in self.n.secs if x["address"] <= dest < x["address"] + x["size"]), None)
            return ("unverified", f"zero-fill object {ob.sym[s][0][:80]} in " + z["name"]) if z and z["type"] == 8 else ("differs", "zero-fill object outside .bss")
        raw = ob.sec(sx)
        if not size and ob.sh[sx][2] & 0x10 and not ob.sh[sx][2] & 0x20: size = ob.sh[sx][9]
        n = min(size or len(raw) - val, 4096); src = raw[val:val + n]; tgt = self.n.at(dest, n)
        if tgt is None: return "differs", "data outside section"
        rs = [r for r in ob.rel.get(sx, []) if val <= r[0] < val + n]; skip = set()
        for o, t, s, a in rs: skip |= set(range(o - val, o - val + (8 if t == 1 else 4)))
        if any(src[i] != tgt[i] for i in range(n) if i not in skip):
            return "differs", "data " + repr(src[:40]) + " vs " + repr(tgt[:40])
        for o, t, s, a in rs:
            p = o - val
            if t == 2 and (id(ob), ob.sym[s][2]) in self.ctx:
                # Jump table entry: PC32 to a label of the function under comparison, S + A - P after linking.
                want = (self.ctx[(id(ob), ob.sym[s][2])] + ob.sym[s][3] + a - (dest + p)) & 0xffffffff
                if struct.unpack_from("<I", self.n.at(dest + p, 4))[0] != want: return "differs", "jump table entry"
                continue
            if t != 1: return "unverified", "relative table"
            if dest + p not in self.n.ptr: return "unverified", "data pointer without relocation"
            if depth >= 4: return "unverified", "depth"
            d2 = self.n.ptr[dest + p]; q = ob.sym[s]; following = p + 16 <= n and not any(x[0] == o + 8 for x in rs)
            if 0 < q[2] < len(ob.sh) and not ob.code(q[2]) and (q[1] == 3 or a):
                ln = struct.unpack_from("<Q", src, p + 8)[0] if following else 1
                x = ob.sec(q[2])[q[3] + a:q[3] + a + min(ln, 4096)]
                r = ("equal", "") if self.n.at(d2, len(x)) == x else ("differs", "pointed bytes " + repr(x[:40]))
            elif q[1] == 3 and ob.code(q[2]):
                k = next((k for k in self.bysec.get((id(ob), q[2]), ()) if ob.sym[k][3] == a), None)
                r = self.resolve(ob, k, d2, False, depth + 1) if k is not None else ("unverified", "section offset in code")
            else: r = self.resolve(ob, s, d2 - a, False, depth + 1)
            if r[0] != "equal": return r[0], "in data: " + r[1]
        return "equal", "data " + (repr(src[:40]) if not rs else f"{n} bytes with {len(rs)} pointers")
