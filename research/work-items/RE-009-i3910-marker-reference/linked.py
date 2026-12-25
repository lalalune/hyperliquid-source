"""Recover the post-ThinLTO inputs and check the ELF that actually ran on synthetic data."""
from collections import defaultdict
from hashlib import sha256
import json
import struct

import refs
from refs import require, uc


def digest(data):
    return sha256(data).hexdigest()


def frame(fde):
    """Keep the CIE, CFA bytes, personality and parsed LSDA through its final action."""
    fields = {k: fde[k] for k in uc.FIELDS + ("sites",)}
    return json.loads(json.dumps(fields, default=bytes.hex))


def post_lto(binary):
    deps = binary.parent / "deps"
    exe, = [p for p in deps.glob("marker_reference-*") if p.samefile(binary)]
    files = []
    for path in deps.glob(exe.name + ".*.o"):
        with path.open("rb") as f:
            if "no-opt" not in path.name and f.read(4) == b"\x7fELF":
                files.append(path)
    require(files, "missing -C save-temps objects")
    return sorted(files)


class Link:
    def __init__(self, binary):
        self.img = uc.Image(binary.read_bytes())
        self.syms = defaultdict(set)
        for name, kind, va in self.img._symtab(".symtab", ".strtab"):
            if kind in (1, 2) and va:
                self.syms[va].add(name)
        dynamic = [s[0] for s in self.img._symtab(".dynsym", ".dynstr")]
        self.addr, self.external = {}, {}
        for off, info, add in self.rela(".rela.dyn"):
            kind = info & 0xffffffff
            if kind == 8:
                self.addr[off] = add
            elif kind in (1, 6):
                self.external[off] = dynamic[info >> 32]
        plt = self.img.secs[".plt"]["address"]
        self.plt = {plt + 16 * (i + 1): dynamic[info >> 32]
                    for i, (_, info, _) in enumerate(self.rela(".rela.plt"))}

    def rela(self, section):
        sec = self.img.secs[section]
        return struct.iter_unpack("<QQq", self.img.data[sec["offset"]:sec["offset"] + sec["size"]])

    def section(self, va):
        return next((name for name, s in self.img.secs.items() if s["address"] and
                     s["address"] <= va < s["address"] + s["size"] and name != ".tbss"), None)

    def read(self, va, n):
        off = self.img._offset(self.section(va), va)
        return self.img.data[off:off + n]

    def cell(self):
        base, = [v for k, v in self.img.symbols.items()
                 if refs.plain(k) == "_ZN16checkpoint_probe6db_hub10BUILD_MODE"]
        require(self.section(base) == ".data", "initial writable section")
        require([i for i in range(32) if base + i in self.addr] == [0], "one relative initializer")
        init = self.addr[base]
        n = self.img.fdes[init]["end"] - init
        return dict(base=hex(base), data=self.read(base, 32).hex(), initializer=hex(init),
                    init_bytes=n, init_sha256=digest(self.img.body(init, n)))

    def field(self, start, body, f):
        off = f["offset"]
        loc = start + off + 4 + struct.unpack_from("<i", body, off)[0] - f["delta"]
        va = self.addr.get(loc, loc) if self.section(loc) == ".got" else loc
        imported = self.plt.get(loc) or self.external.get(loc)
        names = sorted(self.syms.get(va, ()))
        ref = f["compiled"]
        entry = dict(offset=off, operand=body[off:off + 4].hex(), slot=hex(loc), to=imported or hex(va))
        if "undefined" in ref or "function" in ref:
            sym = ref.get("undefined") or ref["function"]
            require(sym == imported or any(refs.plain(n) == sym for n in names),
                    f"{start:#x}+{off}: unresolved {sym}, {names}, {imported}, {va:#x}")
            entry["symbol"] = sym
            if "function" in ref:
                mask = [(a, 4) for a in ref["fields"]]
                observed = digest(refs.raw_equal.closure.masked(self.img.body(va, ref["size"]), mask))
                require(observed == ref["sha256"], f"changed helper at {va:#x}: {sym}")
                entry.update(referent=observed)
            if va in self.img.fdes:
                n = self.img.fdes[va]["end"] - va
                entry.update(bytes=n, linked_sha256=digest(self.img.body(va, n)))
        elif "location" in ref:
            path = self.addr[va]
            n, line, column = struct.unpack("<QII", self.read(va + 8, 16))
            value = [self.read(path, n).decode().replace(str(refs.ROOT), "."), line, column]
            require(value == ref["location"], "linked source location")
            entry["location"] = value
        elif "data" in ref:
            obj = bytes.fromhex(ref["data"])
            raw = self.read(va, len(obj))
            ptrs = [(x, 8) for x in ref["pointers"]]
            mask = refs.raw_equal.closure.masked
            require(mask(raw, ptrs) == mask(obj, ptrs), "linked constant")
            entry["data"] = raw.hex()
            entry["pointers"] = [[o, hex(self.addr[va + o])] for o in ref["pointers"]]
        elif "cell" in ref:
            require(self.section(va) == ".data", "linked static")
            entry["section"] = self.section(va)
        else:
            raise ValueError(ref)
        return entry


def export(binary, rows, target, files):
    link = Link(binary)
    by_symbol = {r["symbol"]: r for r in rows}
    records = {}
    for path in files:
        obj = uc.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            name = sorted(names)[0]
            row = by_symbol.get(refs.plain(name))
            if not row or n != row["bytes"] or name not in link.img.symbols:
                continue
            va = link.img.symbols[name]
            start = int(row["start"], 16)
            code, masks = obj.body(sec, off, n)
            raw = target.elf.body(start, n)
            live = link.img.body(va, n)
            require(uc.same_code(code, masks, raw) and uc.same_code(code, masks, live), "body")
            require(obj.relaxed(sec, off, code, raw) and obj.relaxed(sec, off, code, live), "linker rewrite")
            require(link.img.fdes[va]["end"] - va == n, "linked extent")
            fields = row["fields"]
            require(masks == tuple((f["offset"], 4) for f in fields), "unexpected mask")
            require(all(code[at:at + width] == bytes(width) for at, width in masks), "nonzero operand")
            require(digest(code) == row["sha256"], "compiler digest")
            compiled = obj.frame(sec, off)
            require(not uc.differences(compiled, link.img.frame(va)), "linked FDE, CIE or LSDA")
            verdict = uc.cause(compiled, target.elf.frame(start))
            entries = [link.field(va, live, f) for f in fields]
            require(start not in records, "ambiguous source")
            records[start] = dict(start=hex(start), size=n, source=hex(va), name=name,
                                  object=code.hex(), linked=live.hex(), frame=verdict,
                                  unwind=frame(compiled), edges=entries,
                                  linked_equal=sum(a == b for a, b in zip(live, raw, strict=True)),
                                  raw_equal=sum(a == b for a, b in zip(code, raw, strict=True)))
    require(len(records) == len(rows), "missing live source")
    return [records[k] for k in sorted(records)], link.cell()
