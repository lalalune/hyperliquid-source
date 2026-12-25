"""Actual Rust post-ThinLTO sections and their linked ELF referents, before node placement."""
from collections import defaultdict
import hashlib
import json
import struct

import refs
from refs import require, uc

mask = refs.raw_equal.closure.masked


def digest(data):
    return hashlib.sha256(data).hexdigest()


def frame(fde):
    # Preserve the parsed CIE, CFA, personality, LSDA, types and call-site records.
    return json.loads(json.dumps({k: fde[k] for k in uc.FIELDS + ("sites",)}, default=bytes.hex))


def objects(binary):
    files = []
    for p in sorted(binary.parent.glob(binary.name + ".*.o")):
        with p.open("rb") as f:
            b = f.read(20)
        if "no-opt" not in p.name and b[:4] == b"\x7fELF" and struct.unpack_from("<HH", b, 16) == (1, 62):
            files.append(p)
    require(files, "need Linux x86-64 rustc -Csave-temps output")
    return files


class Link:
    def __init__(self, binary, files):
        self.files = files
        self.img = uc.Image(binary.read_bytes())
        self.names = defaultdict(set)
        symtab = list(self.img._symtab(".symtab", ".strtab"))
        sec = self.img.secs[".symtab"]
        for i, (s, k, v) in enumerate(symtab):
            if k == 2 and v:
                size = struct.unpack_from("<Q", self.img.data, sec["offset"] + 24 * i + 16)[0]
                self.names[v].add((refs.plain(s), size))
        self.rels = {}
        for va, info, add in self.rela(".rela.text"):
            name, _, value = symtab[info >> 32]
            self.rels[va] = (info & 0xffffffff, name, value, add)
        dyn = [s[0] for s in self.img._symtab(".dynsym", ".dynstr")]
        self.got, self.plt = {}, {}
        for va, info, add in self.rela(".rela.dyn"):
            self.got[va] = (info & 0xffffffff, dyn[info >> 32], add)
        for va, info, _ in self.rela(".rela.plt"):
            self.plt[va] = dyn[info >> 32]

    def read(self, va, n):
        sec = next(k for k, s in self.img.secs.items() if s["address"] and k != ".tbss"
                   and s["address"] <= va and va + n <= s["address"] + s["size"])
        start = self.img._offset(sec, va)
        return self.img.data[start:start+n]

    def rela(self, name):
        sec = self.img.secs[name]
        return struct.iter_unpack("<QQq", self.img.data[sec["offset"]:sec["offset"] + sec["size"]])

    def pointer(self, va):
        kind, _, val = self.got[va]
        require(kind == 8, "data pointer")
        return val

    def tls(self, dest, code, ref):
        # OnceCell::initialize_or_wait has a GD -> LE relaxation. refs.py
        # serializes offsets only and still reports "other". Preserve that
        # negative and independently check the real compiler field widths.
        matches = []
        for p in self.files:
            data = p.read_bytes()
            obj = uc.Object(data)
            for names, sec, off, size in obj.functions():
                if size != len(code) or ref["function"] not in names:
                    continue
                raw, fields = obj.body(sec, off, size)
                rel = [[i-off, k, obj.symbol(j), add] for i, (k,j,add) in sorted(obj.relocations(sec).items())
                       if off <= i < off + size]
                require(uc.same_code(raw, fields, code) and obj.relaxed(sec, off, raw, code), "TLS code")
                require(all(self.rels[dest+i][0] == k for i, k, _, _ in rel), "TLS retained relocation")
                matches.append(dict(file=p.name, sha256=digest(data), body=raw.hex(), linked=code.hex(),
                                    rel=rel, fields=[list(r) for r in fields]))
        answer, = matches
        return answer

    def edge(self, start, body, f):
        at = f["offset"]
        p = start + at
        kind, name, value, add = self.rels[p]
        require(kind == f["kind"], "retained ELF relocation type")
        slot = p + 4 + struct.unpack_from("<i", body, at)[0]
        item = dict(offset=at, kind=kind, name=name, value=value, addend=add, slot=slot)
        external = None
        if kind == 9:
            k, imp, addr = self.got[slot]
            item["got"] = [k, imp, addr]
            if k == 6:
                external = imp
            else:
                require(k == 8, "GOT kind")
        elif kind == 4 and value == 0:
            code = self.read(slot, 6)
            require(code[:2] == b"\xff\x25", "PLT entry")
            ptr = slot + 6 + struct.unpack_from("<i", code, 2)[0]
            external = self.plt[ptr]
            item["plt"] = [ptr, code.hex(), external]
        else:
            require(kind in (2, 4), "PC32 or PLT32")
            addr = slot

        ref = f["compiled"]
        if external:
            require(name == external == ref["undefined"], "import")
            item["to"] = external
            return item
        require(addr == value + add + 4, f"linker addend at {p:#x}")
        dest = addr - f["delta"]
        item["to"] = hex(dest)
        if "function" in ref or "undefined" in ref:
            name = ref.get("function", ref.get("undefined"))
            size, = {size for s, size in self.names[dest] if s == name}
            data = self.img.body(dest, size)
            item.update(symbol=name, size=size, sha256=digest(data))
            if "function" in ref:
                fields = [(a, 4) for a in ref["fields"]]
                if f["to"] == "0x5baafe0":
                    item["tls"] = self.tls(dest, data, ref)
                    fields = item["tls"]["fields"]
                key = digest(mask(data, fields))
                require(size == ref["size"] and key == ref["sha256"], "linked callee")
                item["masked"] = key
        elif "location" in ref:
            n, line, col = struct.unpack("<QII", self.read(dest + 8, 16))
            text = self.read(self.pointer(dest), n).decode().replace(str(refs.ROOT), ".")
            item["location"] = [text, line, col]
        elif "data" in ref:
            base = bytes.fromhex(ref["data"])
            item["data"] = self.read(dest, len(base)).hex()
            item["pointers"] = [[i, self.pointer(dest + i)] for i in ref["pointers"]]
        elif "arms" in ref:
            words = struct.unpack(f"<{len(ref['arms'])}i", self.read(dest, 4 * len(ref["arms"])))
            item["arms"] = [dest + x - start for x in words]
        else:
            raise ValueError(ref)
        return item

    def contents(self, row, live):
        # Keep the callee reached by each call instruction. For the two
        # pointer-bearing visitor constants, also keep the resolved string
        # and vtable method, instead of accepting equal pointer masks alone.
        bodies, indirect = {}, {}
        for f, e in zip(row["fields"], live["edges"], strict=True):
            if "function" in f["compiled"]:
                bodies[e["to"]] = self.img.body(int(e["to"], 16), e["size"]).hex()
            for i, ptr in e.get("pointers", []):
                if ptr in self.img.fdes:
                    n = self.img.fdes[ptr]["end"] - ptr
                    indirect[e["to"]] = dict(method=hex(ptr), body=self.img.body(ptr, n).hex())
                else:
                    require(i == 0 and len(e["data"]) == 32, "expected string pair")
                    n = struct.unpack_from("<Q", bytes.fromhex(e["data"]), 8)[0]
                    indirect[e["to"]] = dict(string=hex(ptr), body=self.read(ptr, n).hex())
        return dict(bodies=bodies, indirect=indirect)

    def record(self, row, dest):
        n = row["bytes"]
        require((row["symbol"], n) in self.names[dest], "live symbol and size")
        data = self.img.body(dest, n)
        require(self.img.fdes[dest]["end"] == dest + n, "linked extent")
        require(digest(mask(data, [(f["offset"], 4) for f in row["fields"]])) == row["sha256"],
                "live bytes outside the compiler fields")
        require(sorted(p - dest for p in self.rels if dest <= p < dest+n) ==
                [f["offset"] for f in row["fields"]], "retained relocation set")
        return dict(source=hex(dest), start=row["start"], linked=data.hex(),
                    edges=[self.edge(dest, data, f) for f in row["fields"]],
                    unwind=frame(self.img.frame(dest)))


def source(files, link, target, row, live):
    addr, n = int(live["source"], 16), row["bytes"]
    hits = []
    for path in files:
        data = path.read_bytes()
        obj = uc.Object(data)
        for names, sec, off, size in obj.functions():
            name = sorted(names)[0]
            if size != n or refs.plain(name) != row["symbol"]:
                continue
            body, fields = obj.body(sec, off, n)
            fde = obj.frame(sec, off)
            require(fields == tuple((f["offset"], 4) for f in row["fields"]), "unexpected mask")
            require(all(body[o:o+4] == bytes(4) for o, _ in fields), "nonzero displacement")
            require(digest(body) == row["sha256"], "object text")
            require(frame(fde) == live["unwind"], "object vs linked unwind")
            rels = {o-off: (kind, add) for o, (kind, _, add) in obj.relocations(sec).items() if off <= o < off+n}
            require(all(rels[f["offset"]][0] == f["kind"] for f in row["fields"]), "object kind")
            root = int(row["start"], 16)
            for other in (target.elf.body(root, n), link.img.body(addr, n)):
                require(uc.same_code(body, fields, other) and obj.relaxed(sec, off, body, other),
                        "changed opcode or instruction outside fields")
            hits.append(dict(file=path.name, sha256=digest(data), name=name, body=body.hex(),
                             addends=[rels[o][1] for o, _ in fields]))
    answer, = hits
    return answer
