#!/usr/bin/env python3
"""Fill and audit the remaining relocation fields of a component's registered node #115 windows.

    engine.py --packet DIR --select COMPONENT [--issue N] [--from VA] [--to VA] [--shard PATH] [--limit N]
    engine.py --packet DIR --write | --check | --self-test | --apply
    engine.py --audit COMPONENT [--open FILE]

A packet DIR holds packet.json (what was selected), previous.json (the registry rows as they were), witnesses.json
(every name and peer the predictions use), comparison.json (one record per window) and placed.bin (the filled bodies).

--select reads the registry. --write and --check use only the packet, the evidence files it names and #115.
For each window the destinations that the evidence names are predicted first, from the compiled source, the ELF import
tables, other registered windows and unique constants. Only then are the window's own fields read from #115. A field
is placed when it is a relocation operand of a type its record allows, its destination is valid for that type, and no
prediction contradicts it. Its bytes are the destination's displacement, so for a field without a prediction the
destination is read from #115, not rebuilt. Bytes outside relocation fields are never changed; the opcode bytes that a
psABI relaxation rewrites belong to the field and are derived from the source instruction.

The target is parsed as data and never run.
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

import capstone
import numpy as np
from capstone import x86

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import elf_index  # noqa: E402

NODE = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INDEX = "research/byte-windows.json"
GOT_KINDS = (9, 41, 42)
KIND_NAMES = {2: "PC32", 4: "PLT32", 9: "GOTPCREL", 19: "TLSGD", 22: "GOTTPOFF", 23: "TPOFF32", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}
C_NAMES = {"malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset", "memcmp", "bcmp", "_Unwind_Resume"}
# #115 has serde_json 1.0.151 where these objects were built with 1.0.154, which has the same source 27 lines later
# (RE-002-node115-deps-wave-json-version). The body is equal; the pointed-to Location is not the compiled one.
OTHER_RELEASE = {("serde_json/src/read.rs", 597, 9): (570, 9)}
CONTENT_KEYS = ("bytes", "data_hex", "data", "constant", "literal", "words", "location", "line_col_hex", "table")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def number(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def follow(doc, pointer):
    for key in pointer:
        doc = doc[key]
    return doc


class Files:
    """Repository files, a few kept at a time."""

    def __init__(self, keep=24):
        self.keep, self.docs, self.blobs = keep, {}, {}

    def _get(self, cache, path, load):
        if path not in cache:
            need((ROOT / path).resolve().is_relative_to(ROOT), "path outside the repository: " + path)
            while len(cache) >= self.keep:
                cache.pop(next(iter(cache)))
            cache[path] = load((ROOT / path).read_bytes())
        return cache[path]

    def json(self, path):
        return self._get(self.docs, path, json.loads)

    def body(self, source, size):
        hexed = source.get("encoding") == "hex"
        data = self._get(self.blobs, path := source["path"], lambda b: bytes.fromhex(b.decode("ascii")) if hexed else b)
        begin = source.get("offset", 0)
        data = data[begin:begin + source.get("length", size)]
        need(len(data) == size and sha(data) == source["body_sha256"], "source body changed: " + path)
        return data

    def fields(self, ref):
        """Relocation rows of a registry row, and the record that holds them."""
        if not ref:
            return [], None
        if isinstance(ref, list):
            return ref, None
        owner, value = None, self.json(ref["path"])
        for key in ref["pointer"]:
            owner, value = value, value[key]
        return ([value] if isinstance(value, dict) else value), (owner if isinstance(owner, dict) else None)

    def chain(self, row):
        """The row and every earlier candidate it replaced."""
        while row:
            if set(row) == {"path", "pointer"}:
                row = follow(self.json(row["path"]), row["pointer"])
            yield row
            row = row.get("prior_candidate")


class Image:
    """Static tables of node #115."""

    def __init__(self, data=None):
        self.data, self.patch = data or (ROOT / NODE).read_bytes(), None
        if data is None:
            need(sha(self.data) == SHA256, "another node binary")
        self.secs = [s for s in elf_index.sections(self.data) if s["flags"] & 2 and s["address"] and s["size"]]
        # .tbss occupies no addresses; it would shadow .fini_array.
        self.map = sorted((s["address"], s["address"] + s["size"], s["name"], s) for s in self.secs if s["name"] != ".tbss")
        self.lows = [m[0] for m in self.map]
        self.named = {s["name"]: s for s in self.secs}
        self.starts, self.by_size, self._copies = {}, defaultdict(list), {}
        eh = self.named[".eh_frame"]
        for e in elf_index.unwind_index(self.data)[1]:
            size = struct.unpack_from("<I", self.data, eh["offset"] + e["fde"] - eh["address"] + 12)[0]
            self.starts[e["start"]] = size
            self.by_size[size].append(e["start"])
        rela = self.named[".rela.dyn"]
        table = np.frombuffer(self.data, dtype="<u8", count=rela["size"] // 8, offset=rela["offset"]).reshape(-1, 3)
        table = table[np.argsort(table[:, 0], kind="stable")]
        self.slots, self.info, self.addends = table[:, 0], table[:, 1], table[:, 2]
        sym, names = self.named[".dynsym"], self.named[".dynstr"]
        self.dynsym = []
        for off in range(sym["offset"], sym["offset"] + sym["size"], 24):
            at = names["offset"] + struct.unpack_from("<I", self.data, off)[0]
            self.dynsym.append(self.data[at:self.data.index(b"\0", at)].decode())
        self.got, self.got_of = {}, defaultdict(set)
        got = self.named[".got"]
        lo, hi = np.searchsorted(self.slots, (got["address"], got["address"] + got["size"]))
        for slot, info, addend in zip(self.slots[lo:hi].tolist(), self.info[lo:hi].tolist(), self.addends[lo:hi].tolist()):
            kind = info & 0xffffffff
            # RELATIVE and IRELATIVE (37) addends are the target/resolver address;
            # DTPMOD64/DTPOFF64/TPOFF64 (16/17/18) are TLS module/offset values,
            # not imports. Only GLOB_DAT (6) names an imported symbol.
            self.got[slot] = (addend if kind in (8, 37) else "import:" + self.dynsym[info >> 32] if kind == 6
                              else "tls:%d:%d" % (kind, addend - (1 << 64) if addend >= 1 << 63 else addend) if kind in (16, 17, 18)
                              else "relocation type %d" % kind)
        for slot, value in self.got.items():
            self.got_of[value].add(slot)
        self.plt, self.plt_of = {}, {}
        plt, jumps = self.named[".plt"], self.named[".rela.plt"]
        slot_name = {}
        for off in range(jumps["offset"], jumps["offset"] + jumps["size"], 24):
            slot, info, _ = struct.unpack_from("<QQq", self.data, off)
            slot_name[slot] = self.dynsym[info >> 32]
        for va in range(plt["address"] + 16, plt["address"] + plt["size"], 16):
            stub = self.read(va, 6)
            if stub[:2] == b"\xff\x25":  # jmp [rip+slot]
                name = slot_name.get(va + 6 + struct.unpack_from("<i", stub, 2)[0])
                if name:
                    self.plt[va], self.plt_of[name] = "import:" + name, va
        # Local-exec offsets count back from the end of the aligned TLS block (x86-64 variant II).
        phoff, count = struct.unpack_from("<Q", self.data, 32)[0], struct.unpack_from("<H", self.data, 56)[0]
        heads = [struct.unpack_from("<IIQQQQQQ", self.data, phoff + 56 * i) for i in range(count)]
        tls, = [h for h in heads if h[0] == 7]
        self.tls = tls[3], tls[3] + tls[6]
        self.tp = tls[3] + (tls[6] + tls[7] - 1) // tls[7] * tls[7]
        self._jumps = None

    def copies(self, va):
        """Every function of #115 with the body of the function at va, destinations of its operands aside."""
        if va not in self._copies:
            size = self.starts[va]
            code = self.read(va, size)
            spans = [(off, off + 4) for off, (form, *_) in decode(code, va)[0].items() if form in ("rip", "branch")]
            want = masked(code, spans)
            self._copies[va] = {p for p in self.by_size[size] if masked(self.read(p, size), spans) == want}
        return self._copies[va]

    def section(self, va):
        i = bisect.bisect_right(self.lows, va) - 1
        return self.map[i][2] if i >= 0 and va < self.map[i][1] else None

    def read(self, va, size):
        i = bisect.bisect_right(self.lows, va) - 1
        need(i >= 0 and va + size <= self.map[i][1], "unmapped read %#x" % va)
        section = self.map[i][3]
        if section["type"] == 8:
            return bytes(size)
        off = section["offset"] + va - section["address"]
        data = self.data[off:off + size]
        if self.patch and va <= self.patch[0] < va + size:  # a control of --self-test
            at = self.patch[0] - va
            data = data[:at] + self.patch[1] + data[at + 4:]
        return data

    def relative(self, va):
        i = int(np.searchsorted(self.slots, va))
        return int(self.addends[i]) if i < len(self.slots) and int(self.slots[i]) == va and int(self.info[i]) == 8 else None

    def occurrences(self, want):
        """Up to two addresses that hold a compiled constant which identifies itself."""
        want_, found = normal(want), []
        if not want_:
            return found
        if want_[0] == "blob":
            s = self.named[".rodata"]
            at, end = s["offset"], s["offset"] + s["size"]
            while len(want_[1]) > 3 and len(found) < 2 and (at := self.data.find(want_[1], at, end)) >= 0:
                found.append(s["address"] + at - s["offset"])
                at += 1
            return found
        s = self.named[".data.rel.ro"]
        words = np.frombuffer(self.data, dtype="<u8", count=s["size"] // 8, offset=s["offset"])
        lo, hi = np.searchsorted(self.slots, (s["address"], s["address"] + s["size"] - 24))
        at = ((self.slots[lo:hi][self.info[lo:hi] == 8] - s["address"]) // 8).astype(np.int64)
        if want_[0] == "location":
            if not want_[1]:
                return found
            first, tests = 0, [(2, want_[2] | want_[3] << 32)]
        else:
            first = next((i for i, w in enumerate(want_[1]) if "bytes" in w), None)
            if first is None:
                return found
            tests = [(i - first, w["value"]) for i, w in enumerate(want_[1]) if "value" in w]
        for step, value in tests:
            at = at[(at + step >= 0) & (at + step < len(words))]
            at = at[words[at + step] == value]
        for i in at.tolist():
            va = s["address"] + 8 * (i - first)
            if constant_at(self, va, want) == "constant":
                found.append(va)
                if len(found) == 2:
                    break
        return found

    def jump_tables(self, start, size, blocks, first=None, count=None):
        """Tables of 32-bit offsets that reach exactly `blocks` in order, or whose first `count` entries are in `blocks`."""
        if self._jumps is None:
            s = self.named[".rodata"]
            words = np.frombuffer(self.data, dtype="<i4", count=s["size"] // 4, offset=s["offset"])
            va = s["address"] + 4 * np.arange(len(words), dtype=np.int64)
            reach = va + words
            keep = np.nonzero((reach >= self.named[".text"]["address"]) & (words != 0))[0]
            order = keep[np.argsort(reach[keep], kind="stable")]
            self._jumps = reach[order], va[order]
        reach, va = self._jumps
        lo, hi = (start + first, start + first + 1) if first is not None else (start, start + size)
        a, b = np.searchsorted(reach, (lo, hi))
        found = []
        for base in va[a:b].tolist():
            n = len(blocks) if count is None else count
            if self.section(base) != self.section(base + 4 * n - 1):
                continue
            entries = [base + x - start for x in struct.unpack("<%di" % n, self.read(base, 4 * n))]
            if entries == blocks if count is None else all(e in blocks for e in entries):
                found.append(base)
        return found


def symbol_key(name):
    """What a relocation symbol must share with another occurrence to denote the same function."""
    if not isinstance(name, str):
        return None
    name = re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text."))
    if name in C_NAMES or re.fullmatch(r"_rjem_\w+|__rust_\w+", name):
        return name
    if re.fullmatch(r"_ZN[\w.$]+17h[0-9a-f]{16}E", name):
        return name
    if not re.fullmatch(r"_R[A-Za-z]\w+", name):
        return None
    # Some packets drop the disambiguator of the sysroot crates, which one toolchain fixes.
    return re.sub(r"Cs[0-9A-Za-z]*_(?=4core|5alloc|3std)", "Cs_", name)


def one_per_program(name):
    """Prebuilt, non-generic functions exist once (inline ones as equal copies). Other code is compiled once per codegen
    unit, so another caller's destination says nothing about this one."""
    return name.startswith(("_rjem_", "__rust_")) or not name.startswith(("_ZN", "_RI")) and "INt" not in name and \
        re.match(r"_RNv([MX](s\w*?_)?)?(Nt|Nv)*Cs\w*?_(4core|5alloc|3std)", name) is not None


def source_path(name):
    """`<Type as core::...::Trait>::method` behind a legacy-mangled or demangled name, or None.

    ThinLTO can leave several forms of one function, each with its own hash. These traits have no generic method, so for a
    type without parameters the path alone names the source function.
    """
    if name.startswith("_ZN"):
        rest, parts = name[3:], []
        while m := re.match(r"\d+", rest):
            parts.append(rest[m.end():m.end() + int(m[0])])
            rest = rest[m.end() + int(m[0]):]
        name = "::".join(parts).replace("..", "::").removeprefix("_")
        for code, text in (("$LT$", "<"), ("$GT$", ">"), ("$u20$", " "), ("$RF$", "&"), ("$C$", ",")):
            name = name.replace(code, text)
    m = re.fullmatch(r"(<[a-z_]\w*(?:::\w+)+ as core::(?:clone|cmp|fmt|default|ops::drop)::\w+>::\w+)::h[0-9a-f]{16}", name)
    return m and m[1]


def instance_key(name):
    """The name without its crate disambiguators: one function compiled from two builds of the same crates. For a method of a
    core trait without type parameters the source path."""
    return source_path(name) or re.sub(r"Cs[0-9A-Za-z]*_(?=\d)", "Cs_", name)


def names_type(name, text):
    """Whether a text quoted by hand holds the type of a `<Type as core::...>::method` symbol as a mangled identifier."""
    path = source_path(name)
    kind = path and re.match(r"<(?:\w+::)*(\w+) as ", path)[1]
    return bool(kind) and re.search(r"(?<!\d)%d%s(?![a-z_])" % (len(kind), kind), text) is not None


def field_names(files, row):
    """offset -> (symbol keys, the compiled constants) recorded for a window's fields by it and its predecessors."""
    names, constants = defaultdict(set), {}
    for old in files.chain(row):
        rows, owner = files.fields(old.get("relocations"))
        lists = [rows]
        for key in ("bindings", "references", "unlinked_relocations", "compiled_bindings"):
            if owner and isinstance(owner.get(key), list) and owner[key] is not rows:
                lists.append(owner[key])
        for i, items in enumerate(lists):
            for x in items:
                if not isinstance(x, dict) or not isinstance(x.get("offset"), int):
                    continue
                for key in ("symbol", "rebuilt_symbol", "to", "rebuilt"):
                    name = symbol_key(x.get(key))
                    # Outside the relocation rows only a mangled name is certain to come from the compiled object.
                    if name and (i == 0 or name.startswith("_ZN") or name.startswith("_R")):
                        names[x["offset"]].add(name)
                if i == 0 and x["offset"] not in constants:
                    kept = {k: x[k] for k in CONTENT_KEYS if x.get(k)}
                    if kept:
                        constants[x["offset"]] = kept
    return names, constants


def decode(code, va):
    """({offset: (form, instruction end, mnemonic)} of every four-byte field that can hold a relocation, listing)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out, listing, after = {}, [], 0
    for insn in md.disasm(code, va):
        at = insn.address - va
        after = at + insn.size
        listing.append((at, insn.mnemonic, insn.op_str))
        if insn.disp_offset:
            for op in insn.operands:
                if op.type == x86.X86_OP_MEM:
                    if op.mem.base == x86.X86_REG_RIP:
                        need(struct.unpack_from("<i", insn.bytes, insn.disp_offset)[0] == op.mem.disp, "displacement not at disp_offset")
                        out[at + insn.disp_offset] = "rip", after, insn.mnemonic
                    elif insn.disp_size == 4:
                        form = "fs" if op.mem.segment == x86.X86_REG_FS else "disp"
                        out[at + insn.disp_offset] = form, after, insn.mnemonic
        if insn.imm_offset and insn.imm_size == 4:
            branch = insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL)
            out[at + insn.imm_offset] = "branch" if branch else "imm", after, insn.mnemonic
    need(after == len(code), "linear decode stops at +%d" % after)
    return out, listing


def rewrite(source, x):
    """The instruction bytes a psABI relaxation produces from the source, as lld writes them: {offset: byte}."""
    off, name = x["offset"], x["relaxation"]
    if name == "gotpcrelx-mov-lea":
        need(source[off - 2] == 0x8b, "not a mov load")
        return {off - 2: 0x8d}
    if name == "gotpcrelx-call":
        need(source[off - 2:off] == b"\xff\x15", "not an indirect call")
        return {off - 2: 0x67, off - 1: 0xe8}
    if name in ("tlsgd-gd-le", "tlsgd-gd-ie"):
        new = byte_progress._TLSGD_LE_TARGET if name == "tlsgd-gd-le" else byte_progress._TLSGD_IE_TARGET
        return {off - 4 + i: b for i, b in enumerate(new)}
    need(name == "gottpoff-ie-le", "unknown relaxation")
    rex, opcode, modrm = source[off - 3:off]
    reg, wide = modrm >> 3 & 7, rex == 0x4c
    if opcode == 0x8b:
        new = 0x49 if wide else 0x48, 0xc7, 0xc0 | reg
    elif reg == 4:  # rsp/r12 has no short lea
        new = 0x49 if wide else 0x48, 0x81, 0xc0 | reg
    else:
        new = 0x4d if wide else 0x48, 0x8d, 0x80 | reg << 3 | reg
    return dict(zip(range(off - 3, off), new))


def allowed(x, form, mnemonic):
    """Whether the operand can carry the recorded relocation type."""
    kind, relaxation = kind_of(x), x.get("relaxation")
    if kind == 2:
        return form in ("rip", "branch")
    if kind == 4:
        return form == "branch" or x.get("tls_pair") and form in ("disp", "rip")
    if kind in GOT_KINDS and not relaxation:
        return form == "rip" and mnemonic != "lea"
    if kind in (41, 42):
        return form == "rip" and mnemonic == "lea" or relaxation == "gotpcrelx-call" and form == "branch" and mnemonic == "call"
    if kind == 22:
        return form in ("imm", "disp") and mnemonic in ("mov", "add", "lea")
    if kind == 23:
        return form == "fs" or form == "disp" and mnemonic == "lea" or form == "imm"
    return False


def kind_of(x):
    return x.get("kind", x.get("type"))


def family(register):
    """rax for eax, ax and al, r8 for r8d, and so on."""
    old = re.fullmatch(r"[re]?([abcd])[xl]|[re]?(si|di|bp|sp)l?", register)
    return "r" + (old[1] + "x" if old[1] else old[2]) if old else re.sub(r"(?<=\d)[dwb]$", "", register)


def table_bound(insns, at):
    """(whether the operand at offset `at` is a jump table's address, its entry count from the bounds check or None)."""
    i = bisect.bisect_right([n[0] for n in insns], at) - 1
    if insns[i][1] != "lea":
        return False, None
    base = insns[i][2].split(",")[0]
    index = next((m[1] for _, name, ops in insns[i + 1:i + 8] if name == "movsxd"
                  and (m := re.search(r"\[%s \+ (\w+)\*4\]" % base, ops))), None)
    if index is None:
        return False, None
    for j in range(i - 1, max(-1, i - 15), -1):
        name, ops = insns[j][1:]
        if name in ("jmp", "ret"):
            break
        if name == "cmp":
            left, right = ops.split(", ", 1)
            after = insns[j + 1][1]
            if family(left) != family(index) or after not in ("ja", "jbe", "jae", "jb") or not re.fullmatch(r"0x[0-9a-f]+|\d+", right):
                break
            return True, int(right, 0) + (after in ("ja", "jbe"))
    return True, None


def normal(want):
    """One of ("blob", bytes), ("location", file, line, column), ("words", [...]) or None: the constant a record names."""
    data = want.get("data")
    if isinstance(data, dict):
        want = {"location": [data.get("file"), data.get("line"), data.get("column")]} if data.get("kind") == "location" else {}
    for key in ("bytes", "data_hex", "data", "literal", "constant"):
        if isinstance(want.get(key), str) and want[key]:
            blob = plain(key, want[key])
            if len(blob) == 24 and blob[:8] == bytes(8) and any(blob[16:]) and blob[10:16] == bytes(6):
                return "location", "", *struct.unpack("<II", blob[16:])  # a Location before linking; its path is the probe's
            return "blob", blob
    place = want.get("location")
    if isinstance(place, str) and place.count(":") >= 2:
        place = [*place.rsplit(":", 2)]
        place = [re.sub(r"^/rustc/[0-9a-f]+/", "", place[0]), *map(int, place[1:])] if place[1].isdigit() and place[2].isdigit() else None
    if isinstance(place, list) and len(place) == 3 and isinstance(place[0], str):
        return "location", *place
    if "line_col_hex" in want:
        return "location", "", *struct.unpack("<II", bytes.fromhex(want["line_col_hex"]))
    if isinstance(want.get("words"), list) and all(isinstance(w, dict) and len(w) == 1 for w in want["words"]):
        return "words", want["words"]
    return None


def constant_at(image, va, want):
    """"constant" when #115 holds the compiled constant at va, a note when it holds a known variant, False when it
    does not, and None when the record names nothing checkable."""
    want = normal(want)
    if not want:
        return None
    try:
        if want[0] == "blob":
            return "constant" if image.read(va, len(want[1])) == want[1] else False
        if want[0] == "location":
            text, size = image.relative(va), struct.unpack("<Q", image.read(va + 8, 8))[0]
            if text is None or size > 4096 or not image.read(text, size).decode("utf-8", "replace").endswith(want[1]):
                return False
            line = struct.unpack("<II", image.read(va + 16, 8))
            return "constant" if line == want[2:] else "constant of another release" if OTHER_RELEASE.get(want[1:]) == line else False
        for i, word in enumerate(want[1]):
            (key, value), = word.items()
            to, held = image.relative(va + 8 * i), struct.unpack("<Q", image.read(va + 8 * i, 8))[0]
            if key == "value" and (to is not None or held != value):
                return False
            if key == "bytes" and (to is None or image.read(to, len(value) // 2).hex() != value):
                return False
            if key == "role" and to not in image.starts:
                return False
        return "constant"
    except (ValueError, struct.error):
        return False


def plain(key, value):
    if key == "constant" or key == "literal" and not re.fullmatch(r"([0-9a-f]{2})+", value) or not re.fullmatch(r"([0-9a-f]{2})*", value):
        return value.encode()
    return bytes.fromhex(value)


def predict(image, start, listing, x, blocks, names, want, witnesses):
    """(rule, set of possible addresses, what they stand for, whether that is one destination), or None.

    Never reads the window's own bytes in #115. #115 holds several copies of many inline and generic functions, so a
    symbol whose body occurs more than once predicts the body, not the address: such a field still counts as read.
    An addend other than -4 belongs to a section symbol; the recorded function name is already resolved through it.
    """
    kind = kind_of(x)
    if kind in (19, 22, 23):
        return None
    found = {}
    for name in sorted(names):
        if name in image.plt_of and kind == 4:
            found["import " + name] = "plt", {image.plt_of[name]}, True
        elif "import:" + name in image.got_of and kind in GOT_KINDS and not x.get("relaxation"):
            found["import " + name] = "got-import", image.got_of["import:" + name], True
        else:
            hit = witnesses["symbols"].get(name, {})
            for rule, key in (("window-symbol", "windows"), ("peer-symbol", "peers")):
                places = {w[0] for w in hit.get(key, [])}
                if key == "windows":
                    places |= {w[0] for w in hit.get("instances", [])}
                copies = image.copies(min(places)) if places else set()
                if not places or not places <= copies:
                    continue  # the name stands for more than one function
                one = len(copies) == 1
                if kind in GOT_KINDS and not x.get("relaxation"):
                    slots = set().union(*(image.got_of.get(p, set()) for p in copies))
                    if slots:
                        found[name] = "got-" + rule, slots, one
                else:
                    found[name] = rule, copies, one
                break
    if len({frozenset(v[1]) for v in found.values()}) == 1:
        name = min(found)
        rule, places, one = found[name]
        return rule, places, name, one
    if kind != 2 or found:
        return None
    if isinstance(want.get("table"), list) and all(isinstance(e, int) for e in want["table"]) and len(want["table"]) > 1:
        places = image.jump_tables(start, 0, want["table"], first=want["table"][0])
        return ("jump-table", set(places), "compiled table", True) if len(places) == 1 else None
    is_table, count = table_bound(listing, x["offset"])
    if is_table:
        places = image.jump_tables(start, listing[-1][0] + 1, blocks, count=count) if count and 3 <= count <= 1024 else []
        # A one- or two-way table is too weak a pattern to name an address.
        if len(places) == 1 and len(set(struct.unpack("<%di" % count, image.read(places[0], 4 * count)))) > 2:
            return "jump-table", set(places), "%d entries" % count, True
        return None
    places = image.occurrences(want)
    return ("unique-constant", set(places), normal(want)[0], True) if len(places) == 1 else None


def judge(image, start, listing, x, form, tail, blocks):
    """Destination of one field as #115 holds it: (address, final, class) or a reason not to place it."""
    kind, off = kind_of(x), x["offset"]
    value = struct.unpack("<i", image.read(start + off, 4))[0]
    if kind in (22, 23) or x.get("tls_pair") and form == "disp":
        va = image.tp + value
        return (va, va, "thread-local") if image.tls[0] <= va < image.tls[1] else "TLS offset outside the TLS block"
    va = start + off + tail + value
    section = image.section(va)
    if kind in GOT_KINDS and not x.get("relaxation"):
        if va not in image.got:
            return "GOT field reaches %s" % section
        final = image.got[va]
        if isinstance(final, int) and image.section(final) == ".text" and final not in image.starts:
            return "GOT slot holds an address inside a function"
        return va, final, "got function" if isinstance(final, int) else "got import"
    if section == ".plt":
        return (va, image.plt[va], "plt") if va in image.plt else "not a .plt entry"
    if section == ".text":
        return (va, va, "function") if va in image.starts else "reaches the inside of a function"
    if section is None or form == "branch":
        return "destination in %s" % section
    if section == ".rodata":
        is_table, count = table_bound(listing, off)
        if is_table:
            # Without a bounds check in the code the table is as long as its entries keep reaching instructions.
            run = 0
            while run < (count or 1024) and va + struct.unpack("<i", image.read(va + 4 * run, 4))[0] - start in blocks:
                run += 1
            if run < (count or 1):
                return "jump table entry outside the window's instructions"
            return va, va, "jump table" if count or run > 3 else "jump table of unknown length"
    return va, va, section


def instance_windows(witnesses, names):
    """Windows of the functions the names stand for, where #115 holds instances of one that differ in code."""
    hits = [witnesses["symbols"].get(name, {}) for name in names]
    return {w[0] for hit in hits if "instances" in hit for w in hit.get("windows", []) + hit["instances"]}


def place_window(image, files, row, witnesses, code=None):
    """Predict, then read, then fill one window."""
    start, end = row["start"], row["end"]
    size = end - start
    source = code or files.body(row["source"], size)
    fields = [dict(x) for x in files.fields(row["relocations"])[0]]
    names, constants = field_names(files, row)
    for name, offsets in row.get("shared_names", {}).items():
        for off in offsets:
            names[off].add(name)
    pairs = {x["offset"] + 8: x["relaxation"] for x in fields if kind_of(x) == 19 and "relaxation" in x}
    linked = bytearray(source)
    touched = {}
    for x in fields:
        if x["offset"] in pairs:
            x["tls_pair"] = pairs[x["offset"]]
        extra = rewrite(source, x) if "relaxation" in x else {}
        touched[x["offset"]] = extra
        for i, b in extra.items():
            linked[i] = b
    operands, listing = decode(bytes(linked), start)
    blocks = {n[0] for n in listing}
    # 1. predictions, from everything but this window's bytes in #115
    guesses = {}
    for x in fields:
        op = operands.get(x["offset"])
        if op:
            guesses[x["offset"]] = predict(image, start, listing, x, blocks, names.get(x["offset"], ()),
                                           constants.get(x["offset"], {}), witnesses)
    # 2. the fields as #115 holds them
    target = image.read(start, size)
    peers = [image.read(p, size) for p in row.get("peers", [])]
    out, open_rows, placed = [], [], bytearray(source)
    for x in fields:
        off, op = x["offset"], operands.get(x["offset"])
        want, guess = constants.get(off, {}), guesses.get(off)
        if kind_of(x) == 19:
            # The field lies inside the rewritten thread-pointer load; the paired PLT32 field holds the offset.
            whole = off + 8 in {y["offset"] for y in fields} and all(target[i] == b for i, b in touched[off].items()) and touched[off]
            result = (image.tp, image.tp, "thread-local") if whole else "TLSGD without its named relaxation and paired field"
        elif op is None:
            result = "not a four-byte operand"
        elif not allowed(x, op[0], op[2]):
            result = "%s on a %s operand of %s" % (KIND_NAMES.get(kind_of(x), kind_of(x)), op[0], op[2])
        elif any(target[i] != b for i, b in touched[off].items()):
            result = "opcode differs from the psABI rewrite"
        else:
            result = judge(image, start, listing, x, op[0], op[1] - off, blocks)
        note = None
        if not isinstance(result, str):
            va, final, _ = result
            same = constant_at(image, va, want) if op and op[0] == "rip" else None
            if same is False:  # the record may give the bytes at the symbol, and the operand reach past its start
                same = constant_at(image, va - x["addend"] - op[1] + off, want)
            if guess and va not in guess[1]:
                result = "refuted: %s %s predicts %s, #115 has %#x" % (guess[0], guess[2], "/".join(map(hex, sorted(guess[1])[:4])), va)
            elif same is False:
                result = "compiled constant is not at %#x" % va
            elif same:
                note = same
            elif want.get("table") and result[2].startswith("jump table"):
                note = "constant" if [va + e - start for e in struct.unpack("<%di" % len(want["table"]), image.read(va, 4 * len(want["table"])))] == want["table"] else None
                if not note:
                    result = "compiled jump table is not at %#x" % va
            elif result[2] == "jump table":
                note = "table"
            elif peers and op and op[0] in ("rip", "branch"):
                tail = op[1] - off
                if all(p + off + tail + struct.unpack_from("<i", b, off)[0] == va for p, b in zip(row["peers"], peers)):
                    note = "peer"
        if not guess and not note and not isinstance(result, str) and result[1] in instance_windows(witnesses, names.get(off, ())):
            note = "instance"
        if str(off) in row.get("contradicted", {}):
            result = "contradicted: " + row["contradicted"][str(off)]
        if isinstance(result, str):
            open_rows.append((x, result))
            continue
        va, final, kind_class = result
        placed[off:off + 4] = target[off:off + 4]
        for i, b in touched[off].items():
            placed[i] = b
        basis = guess[0] if guess and guess[3] else "read"
        if guess and not guess[3]:
            note = "body"
        out.append([off, kind_of(x), x["addend"], va, final, kind_class, basis, note])
    # A refuted name shows that the source is another instance of the function. Then no other field of it may be filled either.
    refuted = [x["offset"] for x, why in open_rows if why.startswith("refuted: ")]
    if refuted:
        done = {f[0] for f in out}
        open_rows += [(x, "in a refuted window: see +%d" % refuted[0]) for x in fields if x["offset"] in done]
        open_rows.sort(key=lambda item: item[0]["offset"])
        out, placed = [], bytearray(source)
    # A pair of TLSGD fields stands or falls together.
    left = [{k: v for k, v in x.items() if k in ("offset", "addend", "relaxation", "tls_offset")} | {"kind": kind_of(x), "width": 4}
            for x, _ in open_rows]
    need(not (left and pairs and out), "TLSGD window left partly open")
    placed = bytes(placed)
    compared = byte_progress.compare(placed, target, left)
    need(compared["relocation_qualified"], "%s differs from #115 outside its relocation fields" % row["id"])
    need(compared["raw_equal"] or left, row["id"] + ": placed field differs")
    record = {"id": row["id"], "start": start, "end": end, "source_body_sha256": sha(placed), "target_body_sha256": sha(target),
              "raw_equal": compared["raw_equal"], "raw_equal_bytes": compared["raw_equal_bytes"], "fields": out, "relocations": left,
              "open": [[x["offset"], why] for x, why in open_rows]}
    return record, placed


def compute(packet, image=None, files=None):
    image, files = image or Image(), files or Files()
    rows = json.loads((packet / "previous.json").read_text())["windows"]
    witnesses = json.loads((packet / "witnesses.json").read_text())
    check_witnesses(image, files, witnesses, {(r["start"], r["end"]) for r in rows})
    records, blob = [], bytearray()
    for row in rows:
        need(sha(image.read(row["start"], row["end"] - row["start"])) == row["target_body_sha256"], row["id"] + ": target body")
        record, body = place_window(image, files, row, witnesses)
        record["source_offset"] = len(blob)
        blob += body
        records.append(record)
    return {"target_sha256": SHA256, "summary": summary(records, len(blob)), "records": records}, bytes(blob)


def summary(records, size):
    bases, classes, notes, kinds = Counter(), Counter(), Counter(), Counter()
    shifted = 0
    for r in records:
        for off, kind, addend, va, final, cls, basis, note in r["fields"]:
            bases[basis] += 1
            classes[cls] += 1
            kinds[KIND_NAMES[kind]] += 1
            if basis == "read":
                notes[note or "nothing else"] += 1
            shifted += addend != -4
    reasons = Counter(why.split(":")[0].split(" 0x")[0] for r in records for _, why in r["open"])
    placed = sum(bases.values())
    return {"windows": len(records), "bytes": size, "raw_equal_windows": sum(r["raw_equal"] for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records), "fields": placed + sum(reasons.values()), "placed": placed,
            "predicted_independently": placed - bases["read"], "read_from_115": bases["read"], "left_open": dict(sorted(reasons.items())),
            "by_rule": dict(sorted(bases.items())), "read_fields_also_checked_by": dict(sorted(notes.items())),
            "by_type": dict(sorted(kinds.items())), "by_destination": dict(sorted(classes.items())),
            "fields_with_addend_other_than_-4": shifted}


# ---- selection and witnesses -------------------------------------------------------------------------------------------

def shards():
    """(path, document) of the index and of every shard, one in memory at a time."""
    index = json.loads((ROOT / INDEX).read_text())
    yield INDEX, index
    for path in index.get("shards", []):
        yield path, json.loads((ROOT / path).read_text())


def select(packet, component, issue, low, high, shard, limit):
    files, image = Files(), Image()
    rows, others = [], []
    for path, doc in shards():
        for w in doc.get("windows", []):
            if w["target"] != "node115" or w.get("comparison_mode") == "extent-mismatch":
                continue
            others.append((w["start"], w["end"], refs_of(w)))
            if w["component"] != component or "dependency" in w or not w.get("relocations") or shard not in (None, path) or not low <= w["start"] < high:
                continue
            if files.fields(w["relocations"])[0]:
                rows.append({"shard": path, **w})
    rows.sort(key=lambda w: w["start"])
    rows, excluded, equal = rows[:limit], [], set()
    skip = packet / "skipped.json"
    skip = json.loads(skip.read_text()) if skip.exists() else {}
    for w in rows:
        size = w["end"] - w["start"]
        fields = files.fields(w["relocations"])[0]
        result = byte_progress.compare(files.body(w["source"], size), image.read(w["start"], size), fields)
        if result["raw_equal"]:  # nothing to fill; the row stays as it is
            equal.add(w["id"])
        elif w["id"] in skip:
            excluded.append([w["id"], hex(w["start"]), skip[w["id"]]])
        elif not result["relocation_qualified"]:
            excluded.append([w["id"], hex(w["start"]), "%d bytes differ outside the relocation fields" % len(result["non_relocation_difference_offsets"])])
    rows = [w for w in rows if w["id"] not in equal | {e[0] for e in excluded}]
    chosen = {w["start"] for w in rows}
    others = [o for o in others if o[0] not in chosen]
    keep = ("id", "shard", "start", "end", "target_body_sha256", "evidence", "source", "source_kind", "relocations", "prior_candidate")
    rows = [{k: w[k] for k in keep if k in w} for w in rows]
    # Registered windows whose #115 body is the same outside the fields.
    by_size = defaultdict(list)
    for start, end, *_ in others:
        by_size[end - start].append(start)
    needed = set()
    shared = shared_names(files, rows)
    known = packet / "contradicted.json"
    known = json.loads(known.read_text()) if known.exists() else {}
    need(not set(known) - {r["id"] for r in rows}, "contradicted.json names a window that is not selected")
    for row in rows:
        size = row["end"] - row["start"]
        spans = [(x["offset"], x["offset"] + 4) for x in files.fields(row["relocations"])[0]]
        mine = masked(image.read(row["start"], size), spans)
        peers = [p for p in by_size[size] if masked(image.read(p, size), spans) == mine] if len(mine) - 4 * len(spans) > 15 else []
        if peers:
            row["peers"] = sorted(peers)[:3]
        if row["id"] in known:
            row["contradicted"] = known[row["id"]]
        if row["id"] in shared:
            row["shared_names"] = shared[row["id"]]
            needed |= set(row["shared_names"])
        for names in field_names(files, row)[0].values():
            needed |= names
    packet.mkdir(parents=True, exist_ok=True)
    witnesses = harvest(image, needed, others, [(w["start"], w["end"], refs_of(w)) for w in rows])
    more = packet / "instances.json"
    for name, items in (json.loads(more.read_text()) if more.exists() else {}).items():
        need(name in witnesses, "instances.json: no other witness of " + name)
        hit = witnesses[name]
        hit["instances"] = sorted(hit.get("instances", []) + items)
    dump_lines(packet / "previous.json", {}, "windows", rows)
    dump_lines(packet / "witnesses.json", {}, "symbols", witnesses)
    (packet / "packet.json").write_text(json.dumps({"id": packet.name, "component": component, "issue": issue,
        "from": None if low == 0 else hex(low), "to": None if high == 1 << 63 else hex(high), "shard": shard, "target_sha256": SHA256, "excluded": excluded}, indent=1) + "\n")
    print("selected %d windows; %d symbol names, %d with a witness" % (len(rows), len(needed), len(witnesses)))
    for item in excluded:
        print("not selected %s %s: %s" % tuple(item))


def lineage(files, row):
    """Digests of the compiled bodies a row goes back to, before any field was filled."""
    out = set()
    for old in files.chain(row):
        _, owner = files.fields(old.get("relocations"))
        out.add(old.get("source", {}).get("body_sha256"))
        if owner and isinstance(owner.get("compiled_source"), dict):
            out.add(owner["compiled_source"]["body_sha256"])
    return out - {None}


def own_symbols(files, row):
    """The compiled functions that the evidence of a row, or of a candidate it replaced, names as the source of the body."""
    owners = [files.fields(old.get("relocations"))[1] or {} for old in files.chain(row)]
    return frozenset(o[k] for o in owners for k in ("symbol", "compiled_symbol", "rebuilt_symbol") if isinstance(o.get(k), str))


def shared_names(files, rows):
    """Symbols that other windows record for the same compiled body: copies often keep the body and drop its names.

    Two instances of one generic function can compile to the same bytes and still call different instances. So a row whose
    evidence names its own compiled function takes generic names only from windows with that same function.
    """
    mine = {row["id"]: lineage(files, row) for row in rows}
    own = {row["id"]: own_symbols(files, row) for row in rows}
    wanted, names = set().union(*mine.values()), defaultdict(lambda: defaultdict(set))
    for _, doc in shards():
        for w in doc.get("windows", []):
            old = w
            while old:
                if set(old) == {"path", "pointer"}:
                    break
                digest = old.get("source", {}).get("body_sha256")
                if digest in wanted:
                    donor = own_symbols(files, w)
                    for off, found in field_names(files, w)[0].items():
                        for name in found:
                            names[digest][name, donor].add(off)
                old = old.get("prior_candidate")
    out = {}
    for row in rows:
        known, merged, me = field_names(files, row)[0], defaultdict(set), own[row["id"]]
        for digest in mine[row["id"]]:
            for (name, donor), offsets in names[digest].items():
                if not me or me & donor or name in C_NAMES or one_per_program(name):
                    merged[name] |= {o for o in offsets if not known.get(o)}
        out[row["id"]] = {n: sorted(o) for n, o in sorted(merged.items()) if o}
    return {k: v for k, v in out.items() if v}


def masked(code, spans):
    code = bytearray(code)
    for a, b in spans:
        code[a:b] = bytes(b - a)
    return bytes(code)


def refs_of(row):
    """Where the relocation records of a registry row and of the candidates it replaced are stored."""
    refs = []
    while row:
        if isinstance(ref := row.get("relocations"), dict):
            refs.append((sys.intern(ref["path"]), tuple(ref["pointer"])))
        row = row.get("prior_candidate")
    return refs


def harvest(image, needed, others, selected=()):
    """Where the relocation records of other registered windows put each needed symbol.

    The selected windows themselves count only as further instances: they show that a name stands for more than one body.

    Only records a registry row points at count: the registry comparison has tied those to their window.
    """
    found = defaultdict(lambda: {"windows": {}, "peers": {}, "instances": {}})
    generic = defaultdict(set)
    for name in needed:
        if name.startswith("_R") and not one_per_program(name) or source_path(name):
            generic[instance_key(name)].add(name)
    token = re.compile(rb'"((?:\.text\.)?_[RZ_r][\w.$]+|[a-z]+)"')
    by_path = defaultdict(list)
    chosen = {start for start, *_ in selected}
    for start, end, refs in [*others, *selected]:
        for path, pointer in refs:
            by_path[path].append((start, end, pointer))
    for path in sorted(by_path):
        raw = (ROOT / path).read_bytes()
        keys = {symbol_key(t.decode()) for t in set(token.findall(raw))} - {None}
        if not any(k in needed or instance_key(k) in generic for k in keys) and not any(k[0] == "<" and k.encode() in raw for k in generic):
            continue
        doc = json.loads(raw)
        for start, end, pointer in sorted(by_path[path], key=repr):
            owner = follow(doc, pointer[:-1])
            if not isinstance(owner, dict) or "start" not in owner or number(owner["start"]) != start:
                continue
            name = symbol_key(owner.get("symbol"))
            if name in needed and name not in C_NAMES and start not in chosen:
                found[name]["windows"].setdefault(start, [start, path, pointer[:-1]])
            for twin in generic.get(instance_key(name or str(owner.get("symbol"))), ()):
                if twin != name or start in chosen:
                    found[twin]["instances"].setdefault(start, [start, path, pointer[:-1]])
            rows = owner[pointer[-1]] if start not in chosen else ()
            for i, x in enumerate(rows if isinstance(rows, list) else ()):
                name = symbol_key(x.get("symbol"))
                if name in needed and one_per_program(name) and kind_of(x) in (2, 4, 9) and "relaxation" not in x:
                    final = peer_final(image, start, end, x)
                    if final is not None:
                        found[name]["peers"].setdefault(final, [final, path, [*pointer, i], start, end])
    out = {}
    for name, hit in sorted(found.items()):
        if not hit["windows"] and set(hit["instances"]) <= chosen:  # a selected window alone is no witness
            hit["instances"] = {}
        out[name] = {k: [v[p] for p in sorted(v)] for k, v in hit.items() if v and len(v) <= 64}
    return {k: v for k, v in out.items() if v}


def peer_final(image, start, end, x):
    """The function another window's field of the same symbol reaches in #115."""
    off = x["offset"]
    if x["addend"] != -4 or not 0 <= off <= end - start - 4:
        return None
    va = start + off + 4 + struct.unpack("<i", image.read(start + off, 4))[0]
    if kind_of(x) == 9:
        va = image.got.get(va)
    return va if isinstance(va, int) and va in image.starts else None


def check_witnesses(image, files, witnesses, selected):
    for name, hit in witnesses["symbols"].items():
        for start, path, pointer in hit.get("windows", []):
            node = follow(files.json(path), pointer)
            need(symbol_key(node["symbol"]) == name and number(node["start"]) == start and start in image.starts, "witness window of " + name)
        for start, path, pointer, *named in hit.get("instances", []):
            node = follow(files.json(path), pointer)
            if named:  # from instances.json: another place of the evidence names the function, by hand
                need(names_type(name, named[1]) and named[1] in follow(files.json(path), named[0])
                     and number(node.get("start", node.get("address"))) == start and start in image.starts, "named instance of " + name)
                continue
            need(instance_key(symbol_key(node["symbol"]) or node["symbol"]) == instance_key(name) and number(node["start"]) == start and start in image.starts,
                 "witness instance of " + name)
        for final, path, pointer, start, end in hit.get("peers", []):
            x, owner = follow(files.json(path), pointer), follow(files.json(path), pointer[:-2])
            need((start, end) not in selected, "witness of %s is a window of this packet" % name)
            need(symbol_key(x["symbol"]) == name and number(owner["start"]) == start, "witness field of " + name)
            need(peer_final(image, start, end, x) == final, "witness destination of " + name)


# ---- files, registry, audit --------------------------------------------------------------------------------------------

def dump_lines(path, head, key, value):
    """JSON with one line per record, so that a packet diff stays readable."""
    items = [json.dumps(v, separators=(",", ":")) for v in value] if isinstance(value, list) else \
        [json.dumps(k) + ":" + json.dumps(v, separators=(",", ":")) for k, v in value.items()]
    begin, end = "[]" if isinstance(value, list) else "{}"
    lead = "".join(json.dumps(k) + ":" + json.dumps(v) + ",\n" for k, v in head.items())
    path.write_text("{" + lead + json.dumps(key) + ":" + begin + "\n" + ",\n".join(items) + "\n" + end + "}\n")


def write(packet, check):
    result, blob = compute(packet)
    records = result.pop("records")
    if check:
        old = json.loads((packet / "comparison.json").read_text())
        need(old.pop("records") == json.loads(json.dumps(records)), "comparison.json records differ")
        need(old == json.loads(json.dumps(result)), "comparison.json summary differs")
        need((packet / "placed.bin").read_bytes() == blob, "placed.bin differs")
    else:
        dump_lines(packet / "comparison.json", result, "records", records)
        (packet / "placed.bin").write_bytes(blob)
    print(("check passed: " if check else "wrote: ") + json.dumps(result["summary"], indent=1))
    for r in records:
        for off, why in r["open"]:
            print("open %s %#x+%d: %s" % (r["id"], r["start"], off, why))


STALE = ("size", "source_offset", "source_body_sha256", "relocation_count", "masked_bytes", "raw_equal_bytes", "non_reloc_diffs",
         "relocation_qualified", "reloc_count", "raw_equal")


def replacement(rel, old, row, record):
    """The registry row that points at the filled body and keeps the replaced candidate."""
    new = {k: v for k, v in old.items() if k not in STALE and k != "relocations"}
    new["prior_candidate"] = old
    new["source"] = {"path": rel + "/placed.bin", "encoding": "binary", "offset": record["source_offset"],
                     "length": record["end"] - record["start"], "body_sha256": record["source_body_sha256"]}
    new["evidence"] = rel + "/comparison.json"
    if record["relocations"]:
        new["relocations"] = {"path": rel + "/comparison.json", "pointer": ["records", record["index"], "relocations"]}
    return new


def apply(packet):
    """Point the registry rows at this packet. Run inside work/four/land.sh, which holds the checkout lock."""
    rel = "research/work-items/" + packet.name
    need(packet.resolve() == (ROOT / rel).resolve(), "apply only from " + rel)
    rows = {r["id"]: r for r in json.loads((packet / "previous.json").read_text())["windows"]}
    records = {r["id"]: {**r, "index": i} for i, r in enumerate(json.loads((packet / "comparison.json").read_text())["records"])}
    # A shard moved after --select would be rewritten where nothing reads it (2026-12-26: three rows of an #11390 wave).
    moved = sorted({r["shard"] for r in rows.values()} - set(json.loads((ROOT / INDEX).read_text())["shards"]) - {INDEX})
    need(not moved, "no longer listed as shards, select again: %s" % moved[:3])
    docs, seen = {}, set()
    for path in sorted({r["shard"] for r in rows.values()} | {INDEX}):
        text = (ROOT / path).read_text()
        doc = json.loads(text)
        for i, w in enumerate(doc.get("windows", [])):
            row = rows.get(w["id"])
            if row is None or not records[w["id"]]["fields"]:
                continue
            need(w["id"] not in seen, "duplicate window " + w["id"])
            seen.add(w["id"])
            if w["source"]["path"] == rel + "/placed.bin":
                continue
            need(all(w.get(k) == row.get(k) for k in ("start", "end", "source", "relocations", "evidence", "target_body_sha256")),
                 w["id"] + ": the registry row changed since --select")
            doc["windows"][i] = replacement(rel, w, row, records[w["id"]])
        docs[path] = doc, text
    need(seen == {k for k, r in records.items() if r["fields"]}, "windows not in their shard: %s" % sorted(set(records) - seen)[:3])
    for name in ("placed.bin", "comparison.json"):
        docs[INDEX][0]["evidence_sha256"][rel + "/" + name] = sha((packet / name).read_bytes())
    # The index goes last: it may pin a rewritten shard as evidence, and then holds the digest of its new bytes.
    pins = docs[INDEX][0]["evidence_sha256"]
    for path, (_, text) in docs.items():
        need(path not in pins or pins[path] == sha(text.encode()), path + ": the index pins other bytes of this shard")
    for path in sorted(docs, key=lambda p: p == INDEX):
        doc, text = docs[path]
        lines = text.strip().split("\n")
        indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
        style = dict(indent=indent) if indent else dict(separators=(",", ":"))
        new = json.dumps(doc, ensure_ascii=text.isascii(), **style) + ("\n" if text.endswith("\n") else "")
        (ROOT / path).write_text(new)
        if path in pins:
            pins[path] = sha(new.encode())
    print("registry: %d rows in %d files now point at %s" % (len(seen), len(docs), rel))
    print("\n".join(sorted(docs)))


def audit(component, listing):
    """Every PC-relative, GOT and TLS operand of the component's registered windows, whether or not a record lists it."""
    image, files = Image(), Files()
    code, mine = {}, []
    for _, doc in shards():
        for w in doc.get("windows", []):
            if w["target"] == "node115" and w.get("comparison_mode") != "extent-mismatch":
                code[w["start"]] = w["end"]
                if w["component"] == component and "dependency" not in w:
                    mine.append((w["start"], w["end"], w["id"], bool(w.get("relocations"))))
    data = byte_progress.load_registry(ROOT, "research/data-windows.json")
    spans = sorted((w["address"], w["address"] + w["size"]) for w in data["data_windows"] if w["target"] == "node115")
    lows, count, open_, seen = [s[0] for s in spans], Counter(), defaultdict(set), set()
    for start, end, name, _ in sorted(mine):
        body = image.read(start, end - start)
        for off, (form, after, mnemonic) in decode(body, start)[0].items():
            if form not in ("rip", "branch"):
                continue
            va = start + after + struct.unpack_from("<i", body, off)[0]
            if start <= va < end:
                continue
            count["fields leaving the window"] += 1
            section = image.section(va)
            final = image.got.get(va, va) if section == ".got" else image.plt.get(va) if section == ".plt" else va
            if isinstance(final, str):
                state = "named import" if final.startswith("import:") else final
            elif final is None or image.section(final) is None:
                state = "no section or not a .plt entry"
            elif image.section(final) == ".text":
                state = "registered window" if final in code else "function start without a window" if final in image.starts else "inside a function"
            else:
                i = bisect.bisect_right(lows, final) - 1
                kind = image.section(final)
                state = kind + (" zero fill" if kind == ".bss" else " in a data window" if i >= 0 and final < spans[i][1] else " without a data window")
            count["fields: " + state] += 1
            if (final, state) not in seen:
                seen.add((final, state))
                count["destinations: " + state] += 1
            if state.endswith(("without a window", "without a data window", ".plt entry", "inside a function")) or state.startswith("reloc"):
                open_[state, final if isinstance(final, int) else va].add(start)
    result = {"component": component, "windows": len(mine), "with relocation rows": sum(m[3] for m in mine),
              "extent is not one unwind entry": sum(m[0] not in image.starts for m in mine), **dict(sorted(count.items()))}
    print(json.dumps(result, indent=1))
    if listing:
        Path(listing).write_text(json.dumps([[s, hex(a), [hex(u) for u in sorted(v)[:5]]] for (s, a), v in sorted(open_.items())], indent=0) + "\n")


def self_test(packet):
    """Each corruption must be refused."""
    image, files = Image(), Files()
    rows = json.loads((packet / "previous.json").read_text())["windows"]
    witnesses = json.loads((packet / "witnesses.json").read_text())
    done, clean = Counter(), {}
    for row in rows:
        start, size = row["start"], row["end"] - row["start"]
        source = files.body(row["source"], size)
        record, placed = place_window(image, files, row, witnesses)
        clean[row["id"]] = record
        covered = set()
        for x in files.fields(row["relocations"])[0]:
            covered |= set(range(x["offset"], x["offset"] + 4)) | (set(rewrite(source, x)) if "relaxation" in x else set())
        need(all(placed[i] == source[i] for i in range(size) if i not in covered), row["id"] + ": byte outside the fields changed")
        done["windows whose other bytes are the source's"] += 1
        # One changed source byte outside the fields.
        flip = next(i for i in range(size) if i not in covered)
        broken = bytearray(source)
        broken[flip] ^= 1
        try:
            place_window(image, files, row, witnesses, bytes(broken))
            raise AssertionError(row["id"] + ": flipped byte accepted")
        except ValueError:
            done["flipped code byte refused"] += 1
    # Every field with a prediction, a function, GOT, import or table destination: the same field moved by eight bytes.
    budget = Counter()
    for row in rows:
        for off, kind, addend, va, final, cls, basis, note in clean[row["id"]]["fields"]:
            checked = basis != "read" or cls in ("function", "plt") or note in ("constant", "table")
            if not checked or budget[basis, cls, note] >= 25:
                continue
            budget[basis, cls, note] += 1
            value, = struct.unpack("<i", image.read(row["start"] + off, 4))
            image.patch = row["start"] + off, struct.pack("<i", value + 8)
            record, _ = place_window(image, files, row, witnesses)
            image.patch = None
            refused = [off] == [o for o, why in record["open"] if not why.startswith("in a refuted window")
                                and o not in [q for q, _ in clean[row["id"]]["open"]]]
            if any(why.startswith("refuted: ") for _, why in record["open"]):
                need(not record["fields"], row["id"] + ": refuted window partly filled")
                done["refuted window left unfilled"] += 1
            if note == "table" and not refused:  # arms of equal length: the shifted table also reaches instructions
                done["moved jump table NOT noticed"] += 1
                continue
            if not refused:
                raise AssertionError("%s+%d: destination moved by eight bytes accepted" % (row["id"], off))
            done["moved destination refused (%s)" % ("predicted" if basis != "read" else cls)] += 1
    # A recorded offset or type that the instruction cannot carry.
    seen = Counter()
    for row in rows:
        fields = files.fields(row["relocations"])[0]
        for i, x in enumerate(fields):
            kind = kind_of(x)
            if "relaxation" in x or kind not in (2, 4, 9) or seen[kind] >= 10:
                continue
            seen[kind] += 1
            for change in ({"kind": {2: 4, 4: 9, 9: 4}[kind]},):
                if kind == 2 and decode(files.body(row["source"], row["end"] - row["start"]), row["start"])[0][x["offset"]][0] == "branch":
                    change = {"kind": 9}
                bad = [dict(y) for y in fields]
                bad[i] = {**x, **change}
                bad[i].pop("type", None)
                fake = {**row, "relocations": bad}
                record, _ = place_window(image, files, fake, witnesses)
                need(x["offset"] in [o for o, _ in record["open"]], "wrong type accepted")
                done["wrong relocation type refused"] += 1
            if row["end"] - row["start"] - x["offset"] > 5 and x["offset"] + 1 not in [y["offset"] for y in fields]:
                bad = [dict(y) for y in fields]
                bad[i] = {**x, "offset": x["offset"] + 1}
                try:
                    record, _ = place_window(image, files, {**row, "relocations": bad}, witnesses)
                    if x["offset"] + 1 not in [o for o, _ in record["open"]]:
                        raise AssertionError("shifted offset placed")
                except ValueError:  # the byte that lost its mask differs
                    pass
                done["shifted field offset refused"] += 1
    # A witness that names another function.
    for name, hit in list(witnesses["symbols"].items())[:20]:
        for key in hit:
            bad = json.loads(json.dumps(hit))
            bad[key][0][0] += 16
            try:
                check_witnesses(image, files, {"symbols": {name: bad}}, set())
                raise AssertionError("moved witness accepted")
            except ValueError:
                done["moved witness refused"] += 1
    print("self-test passed: " + json.dumps(done, indent=1))
    return done


def main(argv=None, packet=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    if packet is None:
        ap.add_argument("--packet", type=Path)
    ap.add_argument("--select", metavar="COMPONENT")
    ap.add_argument("--issue", type=int)
    ap.add_argument("--from", dest="low", type=lambda s: int(s, 0), default=0, help="first window start")
    ap.add_argument("--to", dest="high", type=lambda s: int(s, 0), default=1 << 63, help="window starts below this address")
    ap.add_argument("--shard", help="only rows of this registry file")
    ap.add_argument("--limit", type=int, help="at most this many windows")
    ap.add_argument("--audit", metavar="COMPONENT")
    ap.add_argument("--open", metavar="FILE", help="with --audit: write destinations without a registered window here")
    for flag in ("write", "check", "self-test", "apply"):
        ap.add_argument("--" + flag, action="store_true")
    a = ap.parse_args(argv)
    packet = packet or a.packet
    if a.select:
        select(packet, a.select, a.issue, a.low, a.high, a.shard, a.limit)
    if a.write:
        write(packet, False)
    if a.check:
        write(packet, True)
    if a.self_test:
        self_test(packet)
    if a.apply:
        apply(packet)
    if a.audit:
        audit(a.audit, a.open)


if __name__ == "__main__":
    main()
