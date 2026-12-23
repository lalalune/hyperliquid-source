#!/usr/bin/env python3
"""Compare the StructOpt command line of node #115 with a source rebuild, issue #3927.

`verify.py` checks the committed records against the target and reruns the
controls. `verify.py --builds DIR` first derives the records again from the
ELFs written by build.sh. Both sides are read as data. Nothing is executed.
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86 import X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
S = " as structopt::StructOptInternal>::"
DROP = r"^core::ptr::drop_in_place<"
WINDOWS = [
    (0x564D700, "default", "^<node::hl_node::Args" + S + "augment_clap$"),
    (0x564E1A0, "default", "^<node::hl_node::Command" + S + "augment_clap$"),
    (0x5656BF0, "node1", "^<node::hl_node::RunOpts" + S + "augment_clap$"),
    (0x564CCE0, "default", "^<node::hl_node::Args as structopt::StructOpt>::from_clap$"),
    (0x564D390, "default", "^<node::hl_node::RunOpts as structopt::StructOpt>::from_clap$"),
    (0x5654BF0, "default", "^<node::hl_node::Command" + S + "from_subcommand$"),
    (0x561FB30, "default", r"^core::ops::function::FnOnce::call_once\{\{vtable.shim\}\}$"),
    (0x15B1290, "default", "^<base::NodeIp as core::str::traits::FromStr>::from_str$"),
    (0x562FBB0, "default", DROP + "clap::app::App>$"),
    (0x5630BD0, "default", DROP + "clap::args::arg::Arg>$"),
    (0x5640F90, "default", DROP + "alloc::vec::Vec<clap::args::arg_builder::option::OptBuilder>>$"),
    (0x5B1ABE0, "default", DROP + "clap::app::(parser::Parser|App)>$"),
    (0x5B1BAB0, "default", DROP + "clap::args::arg::Arg>$"),
    (0x5B20AB0, "default", DROP + "clap::args::arg_builder::valued::Valued>$"),
    (0x5B22180, "default", DROP + "clap::args::arg_builder::option::OptBuilder>$"),
    (0x5B4D8F0, "default", "^<alloc::vec::Vec<T,A> as core::ops::drop::Drop>::drop$"),
    (0x4E4CA30, "default", "^clap::args::arg_matches::ArgMatches::value_of$"),
    (0x165EA30, "default", DROP + "clap::args::arg_matches::ArgMatches>$"),
    (0x165AE70, "default", "^<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter$"),
    (0x1636460, "default", "^clap::app::parser::Parser::parse_help_subcommand$"),
    (0x165B6D0, "clap32", "^clap::fmt::Colorizer::new$"),
    (0x165F470, "clap32", "^<clap::app::App as core::clone::Clone>::clone$"),
    (0x16729C0, "clap32", "^clap::errors::Error::invalid_value$"),
    (0x2B7B640, "safe", "^hl::args$"),
]
# Functions identified by symbol name: the windows above, and two jemalloc entry
# points that earlier native-libraries windows identify.
KNOWN = {target: pattern for target, _, pattern in WINDOWS}
KNOWN.update({0x6355830: "^_rjem_malloc$", 0x635DE30: "^_rjem_sdallocx$"})
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
PC32, PLT32, GLOB_DAT, RELATIVE, GOTPCREL = 2, 4, 6, 8, 9
PC_RELATIVE = (2, 4, 9, 41, 42)
OPEN = ("unmatched", "section", "code-unmatched", "got-unmatched")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Elf:
    def __init__(self, path):
        self.d = d = Path(path).read_bytes()
        shoff, = struct.unpack_from("<Q", d, 40)
        n, names = struct.unpack_from("<HH", d, 60)
        raw = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + 64 * i) for i in range(n)]
        self.s = {self.text(raw[names][4] + r[0]): r for r in raw}
        self.alloc = sorted((r[3], r[3] + r[5], r[4], self.text(raw[names][4] + r[0])) for r in raw
                            if r[2] & 2 and not r[2] & 0x400 and r[1] != 8 and r[5])
        self.starts = [a[0] for a in self.alloc]
        self.dynamic = {}
        symbols = self.table(".dynsym")
        for name in (".rela.dyn", ".rela.plt"):
            r = self.s[name]
            for at, info, add in struct.iter_unpack("<QQq", d[r[4]:r[4] + r[5]]):
                self.dynamic[at] = (info & 0xFFFFFFFF, symbols[info >> 32][0], add)
        self.fde = {}
        base, where = (self.s[".eh_frame_hdr"][k] for k in (3, 4))
        for i in range(struct.unpack_from("<I", d, where + 8)[0]):
            start, record = struct.unpack_from("<ii", d, where + 12 + 8 * i)
            self.fde[base + start], = struct.unpack_from("<I", d, self.at(base + record) + 12)

    def text(self, at):
        return self.d[at:self.d.index(0, at)].decode()

    def table(self, name):
        r = self.s[name]
        strings = self.s[".dynstr" if name == ".dynsym" else ".strtab"][4]
        out = []
        for i in range(r[5] // 24):
            at, info, _, _, value, size = struct.unpack_from("<IBBHQQ", self.d, r[4] + 24 * i)
            out.append((self.text(strings + at), value, size, info & 15))
        return out

    def where(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.alloc[i] if i >= 0 and va < self.alloc[i][1] else (0, 0, 0, "?")

    def at(self, va):
        a = self.where(va)
        require(a[1], "unmapped address %#x" % va)
        return va - a[0] + a[2]

    def read(self, va, size):
        p = self.at(va)
        return self.d[p:p + size]


def operands(body, va):
    """Four-byte PC-relative operands that leave the function: (offset, kind, destination)."""
    out = []
    for i in MD.disasm(body, va):
        e, at = i.encoding, i.address - va
        if e.modrm_offset and i.modrm >> 6 == 0 and i.modrm & 7 == 5:
            out.append((at + e.disp_offset, PC32, i.address + i.size + i.disp, e.disp_offset - i.size))
        elif i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL):
            if i.operands and i.operands[0].type == X86_OP_IMM:
                t = i.operands[0].imm
                if not va <= t < va + len(body):
                    require(e.imm_size == 4, "short branch out of the function")
                    out.append((at + e.imm_offset, PLT32, t, e.imm_offset - i.size))
    return out


def masked(body, offsets):
    b = bytearray(body)
    for o in offsets:
        b[o:o + 4] = bytes(4)
    return bytes(b)


class Pair:
    """Resolve one reference on both sides and compare what it names."""

    def __init__(self, ours, node):
        self.l, self.r = ours, node
        self.size, self.memo, self.names = {}, {}, collections.defaultdict(set)
        symbols = ours.table(".symtab")
        for plain, (_, value, size, kind) in zip(demangle([x[0] for x in symbols]), symbols):
            if size and kind in (0, 1):
                self.size[value] = max(size, self.size.get(value, 0))
            if kind == 2:
                self.names[value].add(plain)
        # The build keeps its relocations; each one into a data section is where a constant starts.
        marks = {x[1] for x in symbols}
        for name in (".rela.text", ".rela.data.rel.ro"):
            s = ours.s[name]
            for _, info, add in struct.iter_unpack("<QQq", ours.d[s[4]:s[4] + s[5]]):
                marks.add(symbols[info >> 32][1] + add + 4 * (info & 0xFFFFFFFF in PC_RELATIVE))
        self.marks = sorted(m for m in marks if ours.where(m)[3] in (".rodata", ".data.rel.ro"))

    def function(self, a, b):
        """raw: all bytes equal. body: equal outside the PC-relative operands.
        name: this copy differs, but the symbol is the one that KNOWN gives the target."""
        if (a, b) not in self.memo:
            verdict = "unmatched"
            n = self.l.fde.get(a)
            if n and n == self.r.fde.get(b):
                x, y = self.l.read(a, n), self.r.read(b, n)
                f, g = operands(x, a), operands(y, b)
                cut = [q[0] for q in f]
                if x == y:
                    verdict = "raw"
                elif [q[:2] for q in f] == [q[:2] for q in g] and masked(x, cut) == masked(y, cut):
                    verdict = "body"
            if verdict == "unmatched" and any(re.search(KNOWN.get(b, "(?!)"), x) for x in self.names[a]):
                verdict = "name"
            self.memo[a, b] = verdict
        return self.memo[a, b]

    def words(self, a, b, size):
        """Relocated constant. Plain words are equal and pointers name equal things."""
        if size % 8:
            return "unmatched"
        for o in range(0, size, 8):
            p, q = self.l.dynamic.get(a + o), self.r.dynamic.get(b + o)
            if p is None and q is None:
                if self.l.read(a + o, 8) != self.r.read(b + o, 8):
                    return "unmatched"
                continue
            if not p or not q or p[0] != RELATIVE or q[0] != RELATIVE:
                return "unmatched"
            if self.l.where(p[2])[3] == ".text":
                if self.function(p[2], q[2]) == "unmatched":
                    return "unmatched"
            else:
                n, = struct.unpack("<Q", self.l.read(a + o + 8, 8))
                if self.l.read(p[2], n) != self.r.read(q[2], n):
                    return "unmatched"
        return "table"

    def reference(self, kind, a, b, spans):
        x, y = self.l.where(a)[3], self.r.where(b)[3]
        if x != y:
            return "section"
        if x == ".plt":
            names = []
            for elf, va in ((self.l, a), (self.r, b)):
                slot = [q[2] for q in operands(elf.read(va, 16), va) if q[1] == PC32][:1]
                names.append(elf.dynamic[slot[0]][1] if slot and slot[0] in elf.dynamic else va)
            return "import" if names[0] == names[1] else "unmatched"
        if kind == PLT32 or x == ".text":
            return "code-" + self.function(a, b)
        if x == ".got":
            p, q = self.l.dynamic.get(a), self.r.dynamic.get(b)
            if not p or not q or p[0] != q[0]:
                return "unmatched"
            if p[0] == RELATIVE:
                return "got-" + self.function(p[2], q[2])
            return "import" if p[0] == GLOB_DAT and p[1] == q[1] else "unmatched"
        size = self.size.get(a)
        if not size and x in (".rodata", ".data.rel.ro"):
            # A constant without a sized symbol ends where the next one starts.
            i = bisect.bisect_right(self.marks, a)
            size = min(self.marks[i:i + 1] + [a + 4096, self.l.where(a)[1]]) - a
        if x == ".rodata":
            if self.l.read(a, size) == self.r.read(b, size):
                return "constant"
            return self.jump_table(a, b, spans)
        return self.words(a, b, size) if x == ".data.rel.ro" and size else "unmatched"

    def jump_table(self, a, b, spans):
        """Signed entries relative to the table that reach equal offsets in both bodies."""
        (start, end), (other, _) = spans
        count = 0
        while True:
            p, = struct.unpack("<i", self.l.read(a + 4 * count, 4))
            q, = struct.unpack("<i", self.r.read(b + 4 * count, 4))
            if not start <= a + p < end:
                return "jump-table" if count > 2 else "unmatched"
            if a + p - start != b + q - other:
                return "unmatched"
            count += 1


def demangle(names):
    out = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True, text=True, check=True)
    return [re.sub("::h[0-9a-f]{16}$", "", x) for x in out.stdout.split("\n")]


def derive(builds, node):
    rows, blob, loaded = [], b"", {}
    shifted = accepted = twins = 0
    for target, profile, pattern in WINDOWS:
        if profile not in loaded:
            elf = Elf(Path(builds) / ("hl-" + profile))
            table = [x for x in elf.table(".symtab") if x[3] == 2 and x[2]]
            loaded[profile] = elf, list(zip(demangle([x[0] for x in table]), table)), Pair(elf, node)
        elf, names, pair = loaded[profile]
        size = node.fde[target]
        y = node.read(target, size)
        g = operands(y, target)
        cut = [q[0] for q in g]
        best = None
        for name, (_, va, n, _) in sorted(names):
            if n != size or not re.search(pattern, name) or elf.fde.get(va) != n:
                continue
            x = elf.read(va, n)
            f = operands(x, va)
            if [q[:2] for q in f] != [q[:2] for q in g] or masked(x, cut) != masked(y, cut):
                continue
            spans = (va, va + n), (target, target + n)
            refs = [dict(offset=o, width=4, kind=GOTPCREL if elf.where(a)[3] == ".got" else k, addend=add,
                         compiled=a, target=b, result=pair.reference(k, a, b, spans))
                    for (o, k, a, add), (_, _, b, _) in zip(f, g)]
            good = sum(r["result"] not in OPEN for r in refs)
            if best is None or good > best[0]:
                best = good, va, name, x, refs
        require(best, "no equal body for %#x" % target)
        good, va, name, x, refs = best
        for r in refs:
            if r["result"] not in OPEN:
                for step in (-8, 8):
                    shifted += 1
                    got = pair.reference(r["kind"], r["compiled"], r["target"] + step, ((va, va + size), (target, target + size)))
                    if r["kind"] == GOTPCREL and node.dynamic.get(r["target"], 0) == node.dynamic.get(r["target"] + step, 1):
                        twins += 1  # two GOT slots that hold the same address cannot be told apart
                    elif got not in OPEN:
                        accepted += 1
                        print("    still accepted: %#x %+d %s -> %s" % (r["target"], step, r["result"], got))
        rows.append(dict(start=target, end=target + size, profile=profile, symbol=name, compiled_va=va,
                         source_offset=len(blob), source_body_sha256=digest(x), target_body_sha256=digest(y),
                         raw_equal_bytes=sum(p == q for p, q in zip(x, y)), resolved=good, relocations=refs))
        blob += x
    print("destinations moved by 8 bytes: %d tried, %d still accepted, %d reach a GOT slot with the same address" % (shifted, accepted, twins))
    return dict(target_sha256=SHA256, records=rows), blob


def check(report, blob, node):
    require(report["target_sha256"] == SHA256 == digest(node.d), "target identity")
    for r in report["records"]:
        start, size, at = r["start"], r["end"] - r["start"], r["source_offset"]
        require(node.fde.get(start) == size, "FDE extent")
        x, y, refs = blob[at:at + size], node.read(start, size), r["relocations"]
        require(digest(x) == r["source_body_sha256"] and digest(y) == r["target_body_sha256"], "body digest")
        for body, va, side in ((x, r["compiled_va"], "compiled"), (y, start, "target")):
            require(operands(body, va) == [(q["offset"], PC32 if q["kind"] == GOTPCREL else q["kind"], q[side], q["addend"])
                                           for q in refs], side + " operands")
        cut = [q["offset"] for q in refs]
        require(masked(x, cut) == masked(y, cut), "code differs at %#x" % start)
        require(sum(p == q for p, q in zip(x, y)) == r["raw_equal_bytes"], "raw count")


def flips(report, blob, node):
    """Flip one bit in every byte outside the operands."""
    count = 0
    for r in report["records"]:
        size, at, cut = r["end"] - r["start"], r["source_offset"], [f["offset"] for f in r["relocations"]]
        want = masked(node.read(r["start"], size), cut)
        b = bytearray(masked(blob[at:at + size], cut))
        for o in set(range(size)) - {o + k for o in cut for k in range(4)}:
            b[o] ^= 1
            require(b != want, "accepted bit flip")
            b[o] ^= 1
            count += 1
        require(b == want, "restored body")
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", help="directory written by build.sh")
    parser.add_argument("--record", action="store_true", help="write records.json and compiled.bin")
    args = parser.parse_args()
    node = Elf(ROOT / "artifacts/node/115/hl-node")
    records, binary = HERE / "records.json", HERE / "compiled.bin"
    if args.builds:
        report, blob = derive(args.builds, node)
        text = json.dumps(report, separators=(",", ":")) + "\n"
        if args.record:
            records.write_text(text)
            binary.write_bytes(blob)
        require(records.read_text() == text and binary.read_bytes() == blob, "records differ from this build")
        print("records reproduced from the four builds")
    report, blob = json.loads(records.read_text()), binary.read_bytes()
    check(report, blob, node)
    total = raw = 0
    results = collections.Counter()
    for r in report["records"]:
        size, refs = r["end"] - r["start"], r["relocations"]
        total, raw = total + size, raw + r["raw_equal_bytes"]
        results.update(f["result"] for f in refs)
        print("%#x %5d B, raw equal %5d, operands resolved %d/%d, %s, %s" % (
            r["start"], size, r["raw_equal_bytes"], r["resolved"], len(refs), r["profile"], r["symbol"]))
        for f in refs:
            if f["result"] in OPEN:
                print("    open +%#x -> %#x %s" % (f["offset"], f["target"], f["result"]))
    print(len(report["records"]), "functions,", total, "bytes,", raw, "raw equal, all equal outside operands")
    print(dict(sorted(results.items())))
    print("rejected bit flips:", flips(report, blob, node))


if __name__ == "__main__":
    main()
