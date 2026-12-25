"""Predict signed fields without opening any of the nine measured bodies or using recorded destinations."""
from bisect import bisect_right
from collections import defaultdict
import struct

import numpy as np

from replay import digest, refs, require


def only(values):
    values = set(values)
    require(len(values) == 1, f"non-unique set of {len(values)}")
    return next(iter(values))


def stripped(rows):
    return [{"start": int(r["start"], 16), "size": r["bytes"], "sha256": r["sha256"],
             "fields": [{k: f[k] for k in ("offset", "kind", "delta", "compiled")} for f in r["fields"]]}
            for r in rows]


class Blind:
    def __init__(self, target, rows):
        self.held = {r["start"]: r for r in rows}
        self.dynamic = target.node.pointer
        self.got = target.node.slots
        self.plt = target.node.plt
        self.imports = target.node.imports
        self.native = target.native
        self.secs = target.elf.secs
        self.extents = {a: f["end"]-a for a, f in target.elf.fdes.items()}
        self.sizes = defaultdict(list)
        for a, n in self.extents.items():
            if a not in self.held:
                self.sizes[n].append(a)
        self.data = bytearray(target.elf.data)
        for a, r in self.held.items():
            require(self.extents[a] == r["size"], "held boundary")
            b = self.pos(a, ".text")
            self.data[b:b+r["size"]] = b"\xcc"*r["size"]
        self.code_cache = {}
        self.switch_cache = {}

    def pos(self, addr, section):
        sec = self.secs[section]
        return addr-sec["address"]+sec["offset"]

    def read(self, addr, n):
        require(not any(x < addr+n and addr < x+r["size"] for x, r in self.held.items()), "held read")
        for name in (".text", ".rodata", ".data.rel.ro"):
            sec = self.secs[name]
            if sec["address"] <= addr and addr+n <= sec["address"]+sec["size"]:
                off = self.pos(addr, name)
                return bytes(self.data[off:off+n])
        raise ValueError(f"unexpected section for {addr:#x}")

    def edge(self, start, offset, prefix=b"\xe8"):
        """An operand of a different #115 function, checked against its instruction and extent."""
        require(len(prefix) <= offset <= self.extents[start]-4, "operand outside FDE")
        p = start+offset
        require(self.read(p-len(prefix), len(prefix)) == prefix, "witness instruction")
        return p+4+struct.unpack("<i", self.read(p, 4))[0]

    def code(self, c):
        key = c["size"], tuple(c["fields"]), c["sha256"]
        if key not in self.code_cache:
            n, offsets, sha = key
            masks = [(x, 4) for x in offsets]
            self.code_cache[key] = sorted(
                a for a in self.sizes[n] if digest(refs.raw_equal.closure.masked(self.read(a, n), masks)) == sha
            )
        return self.code_cache[key]

    def switch(self, start, arms):
        """Unique relative table where every compiled arm points at start+offset."""
        sec = self.secs[".rodata"]
        base = sec["address"]
        values = np.frombuffer(self.data, "<i4", sec["size"]//4, offset=sec["offset"])
        possible = np.flatnonzero(values + np.arange(0, values.size*4, 4, dtype=np.int64) == start+arms[0]-base)
        candidates = [base+4*int(i) for i in possible]
        return only(a for a in candidates
                    if all(a+struct.unpack("<i", self.read(a+4*j, 4))[0] == start+x
                           for j, x in enumerate(arms)))

    def nearby(self, start, candidates):
        """Census of rel32 branch shapes from the aligned 1 MiB caller region to any copy."""
        lo = start & -0x100000
        hi = lo + 0x100000
        raw = self.data[self.pos(lo, ".text"):self.pos(hi, ".text")]
        starts = sorted(self.extents)
        out = []
        op = np.frombuffer(raw, dtype=np.uint8)
        for i in np.flatnonzero((op[:-4] == 0xe8) | (op[:-4] == 0xe9)):
            i = int(i)
            addr = lo+i+5+struct.unpack_from("<i", raw, i+1)[0]
            if addr not in candidates:
                continue
            caller = starts[bisect_right(starts, lo+i)-1]
            require(caller <= lo+i and lo+i+5 <= caller+self.extents[caller], "branch spans FDE")
            # MOV RDI,RSP or LEA RDI,[RSP+disp8/32] immediately before a call.
            stack = raw[i] == 0xe8 and (raw[i-3:i] == b"\x48\x89\xe7" or
                    raw[i-5:i-1] == b"\x48\x8d\x7c\x24" or raw[i-8:i-4] == b"\x48\x8d\xbc\x24")
            out.append((caller, lo+i-caller+1, addr, stack))
        return out

    def resolve(self, start, f):
        off, kind, c = f["offset"], f["kind"], f["compiled"]
        require(kind in (2, 4, 9) and not f["delta"], "operand type")
        if "undefined" in c:
            name = c["undefined"]
            if name in self.plt and kind == 4:
                return "plt", self.plt[name], 1
            require(kind == 9, "imported GOT call")
            if name in self.imports:
                return "import", only(self.imports[name]), 1
            if name.startswith("_rjem_"):
                target = refs.placer.JEMALLOC[name[6:]]
            else:
                target = only(a for a, symbol in self.native.items() if symbol == name)
            return "native", only(self.got[target]), 1
        if "arms" in c:
            require(start == 0x26985d0 and kind == 2, "unexpected switch")
            return "table", self.switch(start, c["arms"]), 1
        if "data" in c:
            require(kind == 2, "unexpected data load")
            raw = bytes.fromhex(c["data"])
            if start == 0x1696db0:
                # Checkpoint shard name table, in shard-discriminant order.
                base = self.edge(0x1696b90, 90, b"\x48\x8d\x0d")
                sizes = self.edge(0x1696b90, 101, b"\x48\x8d\x0d")
                lens = struct.unpack("<3Q", self.read(sizes, 24))
                words = [(self.dynamic[base+8*i], n) for i, n in enumerate(lens)]
                return "shard-name", only(a for a, n in words if self.read(a, n) == raw), 3
            if c["pointers"]:
                require(c["pointers"] == [0] and raw == struct.pack("<QQQ", 0, 27, 37), "unexpected EOF")
                # Seven short-buffer paths of the independent transaction reader.
                offsets = (0xbf9, 0xcb4, 0xcdd, 0xeae, 0xfdd, 0x10c9, 0x12b9)
                address = only(self.memory_operand(0x1a17fb0, o) for o in offsets)
                require(self.read(address+8, 16) == raw[8:] and
                        self.read(self.dynamic[address], 27) == b"failed to fill whole buffer", "EOF value")
                return "visitor-EOF", address, len(offsets)
            got = only(self.edge(a, 0x30, b"\x48\x8d\x3d") for a in (0x29b0880, 0x2c7f720))
            require(raw == b"\xc0\x02: \xc0\x00" and self.read(got, len(raw)) == raw, "diagnostic format")
            return "format", got, 2

        n = c["size"]
        key = n, c["sha256"]
        if key in {(r["size"], r["sha256"]) for r in self.held.values()}:
            require(kind == 4, "expected direct call")
            # The block scan has two inclusive endpoints, then prefix and decoder.
            edges = {241: [(0x2698000, 0x87), (0x2698000, 0x9d)], 224: [(0x2698000, 0xaa)],
                     398: [(0x2698000, 0x338)], 240: [(0x51eb190, 0x114)]}[n]
            candidate = only(self.edge(a, o) for a, o in edges)
            require(self.held[candidate]["sha256"] == c["sha256"], "wrong compiler child")
            return "scan", candidate, len(edges)
        candidates = self.code(c)
        require(candidates, f"{start:#x}+{off:#x}: no direct candidate ({n} bytes)")
        count = len(candidates)
        if count == 1:
            rule, addr = "unique", candidates[0]
        elif n == 798:
            # All four number calls in the disjoint EvmTxLookup reader use one GOT cell.
            cell = only(self.edge(0x1a17fb0, o, b"\xff\x15") for o in (0x93b, 0x98c, 0x103e, 0x12e8))
            rule, addr = "visitor-number", self.dynamic[cell]
        elif n in (20, 206, 56):
            # One 160-byte rmp_from_slice error path uses the same three helpers.
            literal = self.edge(0x26a4020, 0x2f, b"\x48\x8d\x3d")
            require(self.read(literal, 17) == b"\x10rmp_from_slice: ", "MessagePack diagnostic")
            site, opcode = {20: (0x12, b"\x48\x8d\x05"), 206: (0x5e, b"\xe8"), 56: (0x8e, b"\xe8")}[n]
            rule, addr = "diagnostic", self.edge(0x26a4020, site, opcode)
        elif start in (0x57c4620, 0x57c48f0) and n in (48, 406):
            # Adjacent byte-key constructors each concatenate two parts and clean them up.
            x, y = (0x127, 0x6d) if n == 48 else (0xae, 0x3e)
            addr = only((self.edge(0x57c4710, x), self.edge(0x57c4870, y)))
            rule = "sibling"
        elif n == 48:
            # This is a locality hypothesis. The bodies do not distinguish the 119 copies.
            nearest = only(a for a in candidates if abs(a-start) == min(abs(b-start) for b in candidates))
            nearby = self.nearby(start, candidates)
            vote = only(a for _, _, a, stack in nearby if stack)
            addr = only((nearest, vote))
            rule = "locality"
        else:
            raise ValueError(f"{start:#x}+{off:#x} unexpected {n}-byte candidates")
        require(addr in candidates, "disjoint observation names a different function")
        return rule, only(self.got[addr]) if kind == 9 else addr, count

    def memory_operand(self, start, off):
        opcode = self.read(start+off-3, 3)
        require(opcode[0] in (0x48, 0x4c) and opcode[1] == 0x8d and opcode[2] & 0xc7 == 5, "expected RIP LEA")
        return self.edge(start, off, opcode)


def predict(target, rows, inputs):
    """Only compiler objects, relocation descriptions and the disjoint view enter prediction."""
    blind = Blind(target, rows)
    records, result = [], bytearray()
    for r in rows:
        start = r["start"]
        code = bytearray(inputs[start])
        require(len(code) == r["size"] and digest(code) == r["sha256"], "wrong input")
        fields = []
        for f in r["fields"]:
            off = f["offset"]
            require(code[off:off+4] == bytes(4), "nonzero input")
            rule, address, count = blind.resolve(start, f)
            struct.pack_into("<i", code, off, address-start-off-4)
            fields.append([off, rule, count, hex(address)])
        records.append(dict(start=hex(start), offset=len(result), size=len(code), fields=fields, sha256=digest(code)))
        result.extend(code)
    return records, bytes(result)
