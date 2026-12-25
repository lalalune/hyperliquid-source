#!/usr/bin/env python3
"""Predict all 219 compiler fields using a #115 image with all 25 subjects removed."""
from collections import defaultdict
import json
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from export import HERE, ROWS, digest, require, unique
from unwind_compare_115 import load_target

MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True
RO = ".rodata"
RELOC = ".data.rel.ro"


def nearest(addrs, ref):
    distance = min(abs(a - ref) for a in addrs)
    return unique((a for a in addrs if abs(a - ref) == distance), "nearest specialization")


def alternate(choices, taken):
    require(taken in choices, "disjoint use does not match")
    return unique(set(choices) - {taken}, "other copy")


def overlaps(start, end):
    return any(start < r["end"] and r["start"] < end for r in ROWS)


def withheld(fill):
    image = load_target()
    data = bytearray(image.data)
    for r in ROWS:
        start, end = r["start"], r["end"]
        require(image.fdes[start]["end"] == end, f"FDE {start:#x}")
        pos = image._offset(".text", start)
        data[pos:pos + end - start] = bytes([fill]) * (end - start)
    image.data = bytes(data)
    return image


class Model:
    def __init__(self, image):
        self.image = image
        self.evidence = {"observations": {}, "matches": {}, "imports": {}, "peers": {}}
        self.by_length = defaultdict(list)
        self.instructions = {}
        for a, fde in image.fdes.items():
            if not overlaps(a, fde["end"]):
                self.by_length[fde["end"] - a].append(a)
        self.got = {k: v for k, v in image.slots.items() if self.inside(".got", k, 8)}
        self.peers = {}
        for key, peer in json.loads((HERE / "peers.json").read_bytes()).items():
            a = peer["start"]
            require(image.fdes[a]["end"] == peer["end"] and digest(self.body(a)) == peer["sha256"],
                    f"independent registered dependency {key}")
            self.peers[key] = unique((k for k, v in self.got.items() if v == hex(a)), key)
            self.evidence["peers"][key] = dict(start=a, slot=self.peers[key], id=peer["id"])
        names = [name for name, _, _ in image._symtab(".dynsym", ".dynstr")]

        def dynamic(sym, sec, kind):
            _, data = self.section(sec)
            return unique((at for at, info, add in struct.iter_unpack("<QQq", data)
                           if info & 0xffffffff == kind and not add and names[info >> 32] == sym), sym)
        self.imports = {sym: dynamic(sym, ".rela.dyn", 6) for sym in ("memcpy", "strlen", "free")}
        slot = dynamic("_Unwind_Resume", ".rela.plt", 7)
        base, plt = self.section(".plt")
        self.imports["_Unwind_Resume"] = unique(
            (base + p for p in range(0, len(plt), 16) if plt[p:p+2] == b"\xff\x25"
             and base + p + 6 + struct.unpack_from("<i", plt, p + 2)[0] == slot), "unwind PLT")
        self.evidence["imports"] = self.imports

    def inside(self, name, address, length):
        sec = self.image.secs[name]
        off = address - sec["address"]
        return off >= 0 and off + length <= sec["size"]

    def section(self, name):
        require(name in (RO, RELOC, ".plt", ".rela.plt", ".rela.dyn"), "section whitelist")
        sec = self.image.secs[name]
        pos = sec["offset"]
        return sec["address"], self.image.data[pos:pos + sec["size"]]

    def read(self, name, address, length):
        require(name in (RO, RELOC) and self.inside(name, address, length), "data only")
        pos = self.image._offset(name, address)
        return self.image.data[pos:pos + length]

    def words(self, needle, name=RO):
        require(len(needle) > 0, "empty data match")
        base, data = self.section(name)
        pos = data.find(needle)
        result = []
        while pos != -1:
            result.append(base + pos)
            pos = data.find(needle, pos + 1)
        return result

    def body(self, address):
        end = self.image.fdes[address]["end"]
        require(not overlaps(address, end), f"withheld FDE {address:#x}")
        return self.image.body(address, end - address)

    def edge(self, address, offset, tls=False):
        if address not in self.instructions:
            body = self.body(address)
            ins = list(MD.disasm(body, address))
            require(sum(i.size for i in ins) == len(body), "witness disassembly extent")
            self.instructions[address] = {i.address + i.size - address - 4: i for i in ins}
        ins = self.instructions[address][offset]
        require(ins.size >= 5, "witness field width")
        if tls:
            require(ins.mnemonic == "mov" and ins.imm_size == 4 and ins.op_str.startswith("r13, "), "TLS value")
        elif "rip" in ins.op_str:
            # Capstone 5.0.7 reports disp_size=2 on 66 0f 74 05. Check
            # offset, extent and the complete signed displacement instead.
            require(ins.disp_offset + 4 == ins.size and struct.unpack("<i", ins.bytes[-4:])[0] == ins.disp,
                    "witness RIP displacement")
        else:
            require(ins.mnemonic in ("call", "jmp") and ins.imm_size == 4, "witness direct call")
        value = struct.unpack("<i", ins.bytes[-4:])[0]
        result = value if tls else address + offset + 4 + value
        self.evidence["observations"][f"{address:#x}+{offset:#x}"] = {
            "instruction": ins.mnemonic + " " + ins.op_str, "result": result}
        return result

    def matches(self, name, fn):
        b = bytes.fromhex(fn["raw"])
        mask = bytearray([255] * len(b))
        for pos, _, addend, _ in fn["fields"]:
            require(addend == -4 and 0 <= pos <= len(b) - 4, "helper area")
            mask[pos:pos+4] = bytes(4)
        mask, raw = int.from_bytes(mask, "little"), int.from_bytes(b, "little")
        hits = [a for a in self.by_length[len(b)] if not ((int.from_bytes(self.body(a), "little") ^ raw) & mask)]
        self.evidence["matches"][name] = sorted(hits)
        return hits

    def by_symbol(self, symbol, kind):
        if symbol in self.imports:
            require(kind == (4 if symbol == "_Unwind_Resume" else 9), "dynamic field type")
            return self.imports[symbol]
        require(kind == 9, f"unbound {symbol}")
        return unique((slot for k, slot in self.peers.items()
                       if (k == symbol if k.startswith("rocksdb_") else k in symbol)), symbol)

    def location(self, address):
        _, length, line, col = struct.unpack("<QQII", self.read(RELOC, address, 24))
        file = int(self.image.slots[address], 16)
        return self.read(RO, file, length), line, col

    def location_pair(self, suffix, line, col):
        hits = []
        for pos in self.words(struct.pack("<II", line, col), RELOC):
            loc = pos - 16
            if loc in self.image.slots and self.location(loc)[0].endswith(suffix.encode()):
                hits.append(loc)
        return hits

    def dispatch(self, start, offsets):
        # PC-relative entries point INTO the withheld function. Use only its
        # assigned base and the compiler's local basic block offsets.
        base, data = self.section(RO)
        hits = []
        for k, (first,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
            va = base + k * 4
            if va + first != start + offsets[0]:
                continue
            expected = [start + off - va for off in offsets]
            if list(struct.unpack_from(f"<{len(expected)}i", data, k * 4)) == expected:
                hits.append(va)
        return unique(hits, "jump table")


def predict(model, compiler):
    funcs = compiler["functions"]
    text = {k: bytes.fromhex(v) for k, v in compiler["literals"].items()}
    starts = [r["start"] for r in ROWS]
    hits = {key: model.matches(key, val) for key, val in compiler["helpers"].items()}
    e = model.edge
    slots = model.peers
    special = [dict() for _ in ROWS]

    def assign(i, pairs):
        for k, val in pairs.items():
            require(k not in special[i], "duplicate assignment")
            special[i][k] = val

    # Path conversion, DB write error and owner cleanup. Each vector's
    # normal and cleanup arms determine the matching options specialization.
    arg = e(0x5C94BB0, 24)
    template = unique(model.words(text["path"]), "path format")
    for i, pos in ((0, 55), (1, 44), (2, 55), (13, 54)):
        assign(i, {pos: arg, pos + 80: template})
    msg, location = e(0x58287C0, 290), e(0x58287C0, 297)
    message = b"Could not create RocksDB write options"
    require(model.read(RO, msg, len(message)) == message, "write error message")
    file, line, col = model.location(location)
    require(file.endswith(b"rocksdb/src/db_options.rs") and (line, col) == (3195, 9), "write location")
    assign(3, {287: msg, 294: location})
    clear = unique(hits["clear"], "BTreeMap::clear")
    vectors = [a for a in hits["vec"] if e(a, 46) in hits["options"] and e(a, 46) == e(a, 126)]
    for i in (4, 5, 6):
        tree = nearest(hits["drop"], starts[i])
        vec = nearest(vectors, starts[i])
        opt = e(vec, 46)
        assign(i, {20: clear, 38: tree, 94: opt, 169: tree, 201: vec, 237: opt})
    assign(7, {57: nearest(hits["construct"], starts[7])})

    # Point raw::poll has the same TLS register initialization, destructor
    # and stage specialization. The range output uses its own cell cleanup.
    point = 0x2B2BE60
    require(e(point, 324) == e(point, 446) and e(point, 840) == e(point, 1109)
            and e(point, 1276) == slots["TaskIdGuard"], "poll siblings")
    assign(8, {34: e(point, 136, tls=True), 74: e(point, 324), 115: e(point, 840),
               157: e(point, 446), 207: e(point, 1109), 240: e(point, 1276)})
    output = 0x2B16F30
    cell = e(0x2B2D530, 8)
    file, line, col = model.location(e(output, 245))
    require(file.endswith(b"tokio/src/runtime/task/core.rs") and (line, col) == (427, 22)
            and e(output, 29) == slots["can_read_output"]
            and model.read(RO, e(output, 238), len(text["output"])) == text["output"], "output panic")
    assign(9, {19: e(output, 29), 110: e(cell, 97), 141: e(output, 238),
               148: e(output, 245), 208: e(0x2B316B0, 284)})

    # ReadOptions and iterator drops must agree across all unmeasured
    # repeated instances as well as with the registered C/Rust GOT entries.
    for i in (10, 11, 12):
        others = model.matches(f"drop-{i}", funcs[i])
        require(len(others) >= 2, "read options controls")
        for pos, kind, _, symbol in funcs[i]["fields"]:
            slot = unique({e(a, pos) for a in others}, symbol)
            require(model.by_symbol(symbol, kind) == slot, "drop binding")
            assign(i, {pos: slot})
    assign(14, {247: alternate(model.words(text["pin"]), e(0x3D5E960, 245)),
                564: nearest([starts[10], starts[12]], starts[14])})

    # Two copies of the same base64 data, split by the disjoint engine and
    # the state-table decoder. Every exclusion has a positive consumer.
    engine = unique(hits["engine"], "encode_engine")
    require(e(engine, 182) == slots["FastPortable"], "engine slot")
    tables = []
    for a in model.words(text["vtable"], RELOC):
        good = True
        for pos, length in ((0, 21), (24, 221)):
            func = int(model.image.slots.get(a + pos, "0"), 16)
            if func not in model.image.fdes or len(model.body(func)) != length:
                good = False
        if good:
            tables.append(a)
    assign(15, {140: alternate(model.words(text["engine"]), e(0x3D48180, 124)),
                155: e(engine, 182), 235: e(engine, 267),
                342: alternate(model.words(text["utf8"]), e(engine, 377)),
                349: alternate(tables, e(engine, 384))})
    for pos, off in ((275, 310), (299, 334), (356, 391)):
        choices = model.location_pair(*compiler["locations"][str(off)])
        assign(15, {pos: alternate(choices, e(engine, off))})

    assign(16, {10: model.dispatch(starts[16], compiler["dispatch"])})
    for pos in (42, 155, 242, 300, 358):
        assign(16, {pos: nearest(hits[f"formatter-{pos}"], starts[16])})
    for pos in (61, 117, 174, 208, 261, 319, 377, 439):
        assign(16, {pos: unique(model.words(text[f"format-{pos}"]), f"format-{pos}")})

    # SystemTx wire visitor. Demand agreement of paired free, unwind and
    # cleanup paths, independently of any particular code placement.
    tx, sibling = 0x2689540, 0x267F910
    require(model.read(RO, e(tx, 236), 16) == text["vector_tag"], "visitor constant")
    file, line, col = model.location(e(sibling, 478))
    require(file.endswith(b"serde_core/src/de/value.rs") and (line, col) == (1096, 17), "overflow location")
    assign(17, {83: slots["_rjem_malloc"], 102: slots["raw_vec12handle_error"],
                172: model.imports["memcpy"], 271: nearest(hits["u8"], tx),
                542: e(sibling, 478), 548: e(sibling, 484)})
    for pos, off in ((285, 236), (388, 373), (502, 484), (533, 515), (584, 584), (592, 592),
                     (608, 608), (616, 616), (631, 629), (639, 637), (645, 643)):
        assign(17, {pos: e(tx, off)})
    for pos, sym in ((533, "_rjem_sdallocx"), (584, "_rjem_sdallocx"), (548, "14overflow_panic3add"),
                     (592, "_Unwind_Resume"), (639, "_Unwind_Resume"),
                     (616, "16panic_in_cleanup"), (645, "16panic_in_cleanup")):
        require(special[17][pos] == (model.imports | slots)[sym], f"visitor check {pos}")

    # The FDE-twin labels describe the source examples only. Recover actual
    # targets using the signed visitor and normal paths of the paired drops.
    vtable = e(0x1705900, 138)
    require(vtable == e(0x1705900, 169) and model.image.slots[vtable + 24] == hex(starts[18])
            and text["i32"] == b"i32", "serde i32 visitor")
    signed = {ins.address - 0x1705900: ins.mnemonic + " " + ins.op_str
              for ins in model.instructions[0x1705900].values()}
    require(signed[0x3C] == "cmp rax, 0x7fffffff" and signed[0x54] == "movsxd rcx, eax"
            and signed[0x57] == "cmp rcx, rax", "signed i32 acceptance")
    group = b"f64" + text["i32"] + b"i64u32u64usize"
    assign(18, {14: unique(model.words(group), "numeric names") + 3})
    require(e(0x1C59CB0, 0x48) == starts[19] and e(0x1C59CB0, 53) == slots["9drop_slow"],
            "option release")
    assign(19, {27: e(0x1C59CB0, 53)})
    for i, owner, key in ((20, 0x2473780, "9drop_slow"), (21, 0x247D690, "semaphore")):
        require(e(owner, 0xC4) == starts[i] and e(owner, 98) == e(owner, 135)
                and e(owner, 114) == slots[key], "BTreeMap drop")
        assign(i, {21: e(owner, 98), 38: e(owner, 114), 71: e(owner, 135)})
    # The original twin symbols identify matching compiler templates.
    # Their destinations disagree with the disjoint callers just decoded.
    require(model.read(RO, e(0x14CA700, 14), 3) == b"Nul" and e(0x4C2B070, 27) != special[19][27],
            "earlier twin label controls")
    for i in (20, 21):
        require(e(0x51BE350, 21) != special[i][21], "distinct IntoIter specialization")
    require(e(0x51BE350, 38) == special[20][38] != special[21][38], "distinct Arc release")
    bridge = unique(hits["bridge"], "Rayon helper")
    require(e(bridge, 324) == e(0x57C3A60, 49)
            and e(0x57C3A60, 71) == slots["global_registry"], "Rayon dispatch")
    assign(22, {34: e(bridge, 324), 56: e(0x57C3A60, 71), 125: bridge})
    require(e(0x1695CD0, 8) == slots["5debug17h"], "anyhow debug")
    assign(24, {2: e(0x1695CD0, 8)})

    require(sum(map(len, special)) == 103 and len(funcs) == len(ROWS) == 25, "scope")
    results = []
    for i, fn in enumerate(funcs):
        entries = []
        for pos, kind, add, sym in fn["fields"]:
            extra = pos in special[i]
            result = special[i].pop(pos) if extra else model.by_symbol(sym, kind)
            entries.append(dict(offset=pos, kind=kind, addend=add, symbol=sym, resolved=result,
                                role="new" if extra else "recomputed"))
        require(not special[i], "assignments outside compiler fields")
        results.append((bytes.fromhex(fn["raw"]), entries))
    return results
