#!/usr/bin/env python3
"""RE-005: place the relocations of the cross-CGU bincode-fork codec bodies in node #115.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check     re-derive every destination from the target and relink the committed bodies
  rebuild.py --rebuild   also recompile harness/ with rustc 1.95.0 and require identical facts and bodies
  rebuild.py --write     --rebuild, then write the packet outputs

Order of work: compiler output -> facts; facts + target metadata + functions outside
the measured set -> destinations; only then are measured displacements compared.
The single exception is ANCHOR (see README), which is never credited.
The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
import bisect
from collections import defaultdict
import functools
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SLOTS = "research/work-items/RE-002-node115-thinlto-external-slots-link/bindings.json"
SLOTS_SHA256 = "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"
PC32, PLT32, GOTPCREL = 2, 4, 9

# (target VA, build unit, demangled-enough v0 symbol fragment)
SW, REF, VEC = "NtNtB2_5write10SizeWriter", "QNtNtB2_5write10SizeWriter", "NtNtB2_5write9VecWriter"
SW5, REF5 = SW.replace("B2_", "B5_"), REF.replace("B2_", "B5_")
SW6, REF6 = SW.replace("B2_", "B6_"), REF.replace("B2_", "B6_")
ENC, DEC = "3enc15encode_u8_array", "2de15decode_u8_array"
U8, U32, U64, USIZE = ("2de%sNtB6_6Decode6decode" % t for t in "hmyj")
SLOW = {"m": "2de22varint_decode_u32_slow", "y": "2de22varint_decode_u64_slow", "j": "2de24varint_decode_usize_slow"}
INVALID = "2de27invalid_varint_discriminant"
VAR64 = "3enc17varint_encode_u64"
RESERVE = "7reserve21do_reserve_and_handle"
WINDOWS = [
    (0x232b1b0, "a", U8), (0x2787fd0, "a", f"{ENC}Kj14_INtB2_11EncoderImpl{VEC}"),
    (0x2788050, "c", f"3encAyj4_NtB6_6Encode6encodeINtB6_11EncoderImpl{SW6}"),
    (0x27880f0, "a", f"{ENC}Kj20_INtB2_11EncoderImpl{SW}"),
    (0x2788120, "a", f"{ENC}Kj20_INtB2_11EncoderImpl{VEC}"),
    (0x2cd79c0, "a", U32), (0x2cd7ac0, "a", U64), (0x2cd7bb0, "a", USIZE),
    (0x4e04fc0, "a", U8),
    (0x5821150, "a", U32), (0x5821250, "a", U64), (0x5821340, "a", USIZE),
    (0x58214b0, "a", f"{DEC}Kj800_"),
    (0x58220e0, "a", f"3encmNtB5_6Encode6encodeINtB5_11EncoderImpl{SW5}"),
    (0x5822160, "a", f"3encmNtB5_6Encode6encodeINtB5_11EncoderImpl{REF5}"),
    (0x58221e0, "a", f"{ENC}Kj14_INtB2_11EncoderImpl{VEC}"),
    (0x5822260, "a", f"{ENC}Kj20_INtB2_11EncoderImpl{VEC}"),
    (0x58222e0, "b", f"3encAyj4_NtB6_6Encode6encodeINtB6_11EncoderImpl{REF6}"),
    (0x5822370, "a", f"{ENC}Kj20_INtB2_11EncoderImpl{SW}"),
    (0x58223a0, "a", f"{ENC}Kj14_INtB2_11EncoderImpl{SW}"),
    (0x58223d0, "b", f"3encAyj4_NtB6_6Encode6encodeINtB6_11EncoderImpl{SW6}"),
    (0x5822460, "a", f"{ENC}Kj20_INtB2_11EncoderImpl{REF}"),
    (0x5822490, "a", SLOW["m"]), (0x58225c0, "a", SLOW["y"]), (0x5822710, "a", SLOW["j"]),
    (0x5822850, "b", f"{VAR64}{REF}"), (0x5822910, "b", f"{VAR64}{VEC}"), (0x5822b90, "b", f"{VAR64}{SW}"),
    (0x5b56950, "a", U8),
]
# Compiled only to identify callees; no new byte credit.
REFERENCES = {"invalid": ("a", INVALID + "j"), "varint_c": ("c", f"{VAR64}{SW}")}
ANCHOR = 0x5822490          # supplies the merged slot of the defining CGU; its three fields stay masked
DEFINING_SPAN = 0x2000      # measured windows this close to the 14-byte definition share its CGU


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- compiler side

class Object:
    def __init__(self, data):
        self.data = data
        shoff = struct.unpack_from("<Q", data, 40)[0]
        count, names = struct.unpack_from("<HH", data, 60)
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(count)]
        self.names = names
        symtab = next(s for s in self.sh if s[1] == 2)
        strs = self.sh[symtab[6]][4]
        self.syms = []
        for pos in range(symtab[4], symtab[4] + symtab[5], 24):
            name, info, _, shndx, value, size = struct.unpack_from("<IBBHQQ", data, pos)
            self.syms.append((self.text(strs + name), info & 15, shndx, value, size))
        self.rel = defaultdict(list)
        for s in self.sh:
            if s[1] == 4:
                for pos in range(s[4], s[4] + s[5], 24):
                    off, info, add = struct.unpack_from("<QQq", data, pos)
                    self.rel[s[7]].append((off, info & 0xffffffff, add, info >> 32))

    def text(self, pos):
        return self.data[pos:self.data.index(b"\0", pos)].decode()

    def section(self, i):
        return self.data[self.sh[i][4]:self.sh[i][4] + self.sh[i][5]]

    def section_name(self, i):
        return self.text(self.sh[self.names][4] + self.sh[i][0])

    def function(self, fragment):
        hits = [s for s in self.syms if s[1] == 2 and s[2] and
                re.search("Cs[0-9A-Za-z]+_12bincode_fork" + re.escape(fragment), s[0])]
        check(len(hits) == 1, f"{len(hits)} compiled functions for {fragment}")
        name, _, idx, value, size = hits[0]
        check(value == 0 and size == len(self.section(idx)), "whole-section function")
        return name, idx

    def role(self, owner, idx, rel, ir):
        """Describe what a relocation refers to, from the object file alone."""
        off, kind, add, sym = rel
        name, stype, shndx, value, _ = self.syms[sym]
        check(add == -4, "PC-relative addend")
        if stype == 3:                               # section symbol: use its private content
            name, value = self.section_name(shndx), 0
        if kind == PC32 and name.startswith(".data.rel.ro"):
            raw, inner = self.section(shndx), self.rel[shndx]
            check(len(raw) == 24 and len(inner) == 1, "one Location per section")
            zero, size, line, column = struct.unpack("<QQII", raw)
            (pos, rtype, start, psym), = inner
            check((zero, pos, rtype) == (0, 0, 1), "Location pointer")
            path = self.section(self.syms[psym][2])[start + self.syms[psym][3]:][:size]
            return dict(role="location", path=path.decode(), line=line, column=column)
        if kind == PC32:
            check(name.startswith(".rodata"), "jump table section")
            cells = self.rel[shndx]
            check([c[0] for c in cells] == list(range(0, len(self.section(shndx)), 4)), "dense table")
            check(all(c[1] == PC32 and self.syms[c[3]][2] == idx for c in cells), "table labels")
            return dict(role="jump_table", labels=[self.syms[c[3]][3] + c[2] - c[0] for c in cells])
        bare = name.removeprefix(".text.unlikely.").removeprefix(".text.")
        if kind == GOTPCREL:
            if bare.endswith("panic_const_add_overflow"):
                return dict(role="panic_slot", symbol=bare)
            if bare == "memcpy":
                return dict(role="dynamic_slot", symbol=bare)
            for t, slow in SLOW.items():
                if slow in bare:
                    return dict(role="slow_slot", integer=t)
            if INVALID in bare:
                types = set(re.findall(INVALID + "([a-z])", ir[owner]))
                check(len(types) == 1, "one discriminant type per caller")
                return dict(role="invalid_slot", integer=types.pop())
        if kind == PLT32:
            if RESERVE in bare:
                return dict(role="reserve")
            if VAR64 in bare:
                return dict(role="varint_encode_u64", writer="&mut SizeWriter" if VAR64 + "Q" in bare else "SizeWriter")
        raise ValueError(f"unclassified relocation {owner}+{off:#x} -> {name}")


def build(dest):
    base = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Csymbol-mangling-version=v0"]
    fork = ["--extern", f"bincode_fork={dest}/libbincode_fork.rlib"]

    def run(*args):
        subprocess.run(base + [str(a) for a in args], cwd=HERE / "harness", check=True, capture_output=True)
    run("--crate-type=rlib", "--crate-name=bincode_fork", "-Cembed-bitcode=yes",
        "-o", dest / "libbincode_fork.rlib", "z_forks/bincode-fork/src/lib.rs")
    run("--crate-type=rlib", "--emit=obj", *fork, "-o", dest / "a.o", "caller_a.rs")
    # Before MergeFunctions runs, each caller still names its own discriminant instance.
    run("--crate-type=rlib", "--emit=llvm-ir", "-Cno-prepopulate-passes", *fork, "-o", dest / "a.ll", "caller_a.rs")
    units = {"a": Object((dest / "a.o").read_bytes())}
    for u in "bc":
        run("--crate-type=bin", "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps", *fork,
            "--out-dir", dest / u, f"caller_{u}.rs")
        obj, = (dest / u).glob(f"caller_{u}.caller_{u}.*-cgu.0.rcgu.o")
        units[u] = Object(obj.read_bytes())
    ir = {m[1]: m[2] for m in re.finditer(r'^define [^\n]*@"?([\w.$]+)"?\([^\n]*\{\n(.*?)^\}',
                                          (dest / "a.ll").read_text(), re.M | re.S)}
    return units, ir


def facts_from(units, ir):
    bodies, rows, refs = bytearray(), [], {}

    def describe(unit, fragment):
        obj = units[unit]
        name, idx = obj.function(fragment)
        body = obj.section(idx)
        rels = []
        for rel in sorted(obj.rel[idx]):
            check(body[rel[0]:rel[0] + 4] == bytes(4), "unlinked field")
            rels.append(dict(offset=rel[0], type=rel[1], width=4, addend=rel[2], **obj.role(name, idx, rel, ir)))
        return name, body, rels
    for va, unit, fragment in WINDOWS:
        name, body, rels = describe(unit, fragment)
        rows.append(dict(start=va, size=len(body), unit=f"caller_{unit}", symbol=name,
                         source_offset=len(bodies), source_sha256=sha(body), relocations=rels))
        bodies += body
    for key, (unit, fragment) in REFERENCES.items():
        name, body, rels = describe(unit, fragment)
        refs[key] = dict(symbol=name, body=body.hex(), relocations=rels)
    return dict(windows=rows, references=refs), bytes(bodies)


# ------------------------------------------------------------------ target side

class Image:
    def __init__(self, data):
        check(sha(data) == SHA256, "target digest")
        self.data = data
        self.sec = {s["name"]: s for s in sections(data)}
        self.ends = {f["start"]: f["end"] for f in fde_extents(data)[1] if f["end"] > f["start"]}
        self.starts = sorted(self.ends)
        self.sizes = defaultdict(list)
        for a in self.starts:
            self.sizes[self.ends[a] - a].append(a)
        got = self.sec[".got"]
        self.relative, self.got_targets, self.dynamic = {}, defaultdict(list), defaultdict(list)
        s = self.sec[".rela.dyn"]
        dynsym, dynstr = self.sec[".dynsym"]["offset"], self.sec[".dynstr"]["offset"]
        for pos in range(s["offset"], s["offset"] + s["size"], 24):
            addr, info, add = struct.unpack_from("<QQq", data, pos)
            inside = got["address"] <= addr < got["address"] + got["size"]
            if info == 8:
                self.relative[addr] = add
                if inside:
                    self.got_targets[add].append(addr)
            elif inside and info & 0xffffffff == 6:
                start = dynstr + struct.unpack_from("<I", data, dynsym + 24 * (info >> 32))[0]
                self.dynamic[data[start:data.index(b"\0", start)].decode()].append(addr)

    def off(self, va, name=".text"):
        s = self.sec[name]
        check(s["address"] <= va < s["address"] + s["size"], f"{va:#x} outside {name}")
        return s["offset"] + va - s["address"]

    def body(self, va):
        o = self.off(va)
        return self.data[o:o + self.ends[va] - va]

    def owner(self, va):
        a = self.starts[bisect.bisect_right(self.starts, va) - 1]
        return a if va < self.ends[a] else None

    def hits(self, body, rels):
        """All complete FDEs equal to body outside its relocation fields."""
        first = min([r["offset"] for r in rels], default=len(body))
        fields = [{k: r[k] for k in ("offset", "type", "width", "addend")} for r in rels]
        return [a for a in self.sizes[len(body)] if self.body(a)[:first] == body[:first]
                and compare(body, self.body(a), fields)["relocation_qualified"]]

    def _fields(self, name, total):
        """Aligned-agnostic 4-byte fields x at p in a section with x == total - p (mod 2**32)."""
        s = self.sec[name]
        lo, hi = s["offset"], s["offset"] + s["size"]
        k, p, n, out = total - s["address"], 0, s["size"], []
        while p < n - 3:
            high = (k - p) >> 8
            end = k - (high << 8)                    # last p sharing the upper 24 bits
            pat, stop = (high & 0xffffff).to_bytes(3, "little"), min(lo + end + 4, hi)
            q = self.data.find(pat, lo + p + 1, stop)
            while q != -1:
                if self.data[q - 1] == (k - (q - 1 - lo)) & 255:
                    out.append(s["address"] + q - 1 - lo)
                q = self.data.find(pat, q + 1, stop)
            p = end + 1
        return out

    @functools.cache
    def callers(self, va):
        """(site, owning FDE) of every E8/E9 rel32 in .text reaching va."""
        sites = [p for p in self._fields(".text", va - 4) if self.data[self.off(p) - 1] in (0xe8, 0xe9)]
        return [(p, self.owner(p)) for p in sites if self.owner(p) is not None]

    def relro_refs(self, va):
        """lea reg, [rip+d] destinations in .data.rel.ro."""
        s, b = self.sec[".data.rel.ro"], self.body(va)
        out = set()
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", b[:-4]):
            if m.start() + 7 <= len(b):
                d = va + m.start() + 7 + struct.unpack_from("<i", b, m.start() + 3)[0]
                if s["address"] <= d < s["address"] + s["size"]:
                    out.add(d)
        return out


class Placer:
    def __init__(self, image, facts, bodies, inputs):
        self.im, self.facts = image, facts
        self.rows = {w["start"]: w for w in facts["windows"]}
        self.src = {w["start"]: bodies[w["source_offset"]:w["source_offset"] + w["size"]] for w in facts["windows"]}
        # Everything already credited to serialization is off limits as placement evidence.
        self.measured = set(self.rows) | set(inputs["excluded_serialization_starts"])
        raw = (ROOT / SLOTS).read_bytes()
        check(sha(raw) == SLOTS_SHA256, "pinned slots")
        self.pinned = {n: a for _, n, a in json.loads(raw)["bindings"]}
        self.reserves = inputs["reserve_copies"]
        check(all(image.ends[c] - c == 142 for c in self.reserves), "reserve copy extents")
        self.notes = {}

    def only(self, values, what):
        values = list(values)
        check(len(values) == 1, f"{what}: {[hex(v) for v in values]}")
        return values[0]

    def jump_table(self, va, role):
        labels = role["labels"]
        found = [t for t in self.im._fields(".rodata", va + labels[0]) if t % 4 == 0]
        out = []
        for t in found:
            want = struct.pack(f"<{len(labels)}i", *(va + x - t for x in labels))
            o = self.im.off(t, ".rodata")
            if self.im.data[o:o + len(want)] == want:
                out.append(t)
        return self.only(out, "jump table"), "unique .rodata table whose cells decode to this function's compiled labels"

    @functools.cache
    def location_copies(self, path, line, column):
        s, wire = self.im.sec[".data.rel.ro"], struct.pack("<QII", len(path), line, column)
        out, pos, end = [], s["offset"], s["offset"] + s["size"]
        while (pos := self.im.data.find(wire, pos, end)) != -1:
            addr = s["address"] + pos - s["offset"] - 8
            ptr = self.im.relative.get(addr)
            if ptr is not None:
                o = self.im.off(ptr, ".rodata")
                if self.im.data[o:o + len(path)] == path.encode():
                    out.append(addr)
            pos += 1
        return tuple(out)

    def location(self, va, role):
        copies = self.location_copies(role["path"], role["line"], role["column"])
        markers, i = set(), bisect.bisect_left(self.im.starts, va)
        for step in (-1, 1):
            seen, j = 0, i if step == 1 else i - 1
            while seen < 8:
                a = self.im.starts[j]
                refs = self.im.relro_refs(a) - set(copies) if a not in self.measured else set()
                seen, j = seen + bool(refs), j + step
                markers |= refs
        near = sorted((min(abs(c - m) for m in markers), c) for c in copies)
        check(near[0][0] <= 0x200 and (len(near) == 1 or near[1][0] >= 0x1000), f"Location block at {va:#x}: {near}")
        self.notes[f"location@{va:#x}"] = dict(copies=[hex(c) for c in copies], distance=[[hex(d), hex(c)] for d, c in near[:2]])
        return near[0][1], "only equal Location record inside the .data.rel.ro block used by the 16 nearest outside FDEs"

    @functools.cache
    def slow(self, t):
        va = self.only((w for w, u, f in WINDOWS if f == SLOW[t]), "slow window")
        hit = self.only(self.im.hits(self.src[va], self.rows[va]["relocations"]), "slow body")
        check(hit == va, "slow body address")
        return self.only(self.im.got_targets[hit], "slow slot")

    @functools.cache
    def invalid(self):
        ref = self.facts["references"]["invalid"]
        va = self.only(self.im.hits(bytes.fromhex(ref["body"]), ref["relocations"]), "discriminant body")
        slots = {t: self.slow(t) + 8 for t in SLOW}
        check(sorted(slots.values()) == sorted(self.im.got_targets[va]), "one discriminant slot after each slow slot")
        return va, slots

    def invalid_slot(self, va, role):
        home, slots = self.invalid()
        if abs(va - home) >= DEFINING_SPAN:
            return slots[role["integer"]], "slot following the slow decoder slot of the same integer type"
        if va == ANCHOR:
            return None, "anchor: destination not derived, left masked"
        at = {ANCHOR + r["offset"] + 4 + struct.unpack_from("<i", self.im.body(ANCHOR), r["offset"])[0]
              for r in self.rows[ANCHOR]["relocations"] if r["role"] == "invalid_slot"}
        slot = self.only(at, "anchor slot")
        check(slot in slots.values(), "anchor slot is a discriminant slot")
        return slot, f"merged symbol of the defining CGU, read from the uncredited anchor {ANCHOR:#x}"

    @functools.cache
    def writers(self):
        twins = self.im.hits(self.src[0x5822850], self.rows[0x5822850]["relocations"])
        check(twins == [0x5822850, 0x5822b90], "twin bodies")
        calls = {t: {o for _, o in self.im.callers(t)} - self.measured for t in twins}
        out = {}
        for writer, sibling in (("SizeWriter", 0x58220e0), ("&mut SizeWriter", 0x5822160)):
            hit = self.only(self.im.hits(self.src[sibling], self.rows[sibling]["relocations"]), "typed sibling")
            users = {o for _, o in self.im.callers(hit)} - self.measured
            votes = {t: len(users & calls[t]) for t in twins}
            out[writer] = self.only((t for t in twins if votes[t]), f"writer type {votes}")
            self.notes[f"writer {writer}"] = {hex(t): n for t, n in votes.items()}
        check(len(set(out.values())) == 2, "distinct writers")
        return out

    def varint_encode_u64(self, va, role):
        if self.rows[va]["unit"] == "caller_c":
            ref = self.facts["references"]["varint_c"]
            return (self.only(self.im.hits(bytes.fromhex(ref["body"]), ref["relocations"]), "varint body"),
                    "unique full-body match of the callee compiled in the same unit")
        return self.writers()[role["writer"]], "twin body selected by outside callers that also call the same-writer u32 encoder"

    @functools.cache
    def reserve_sites(self):
        check(len(self.reserves) > 2, "reserve copies")
        return sorted((p, c) for c in self.reserves for p, o in self.im.callers(c) if o not in self.measured)

    def reserve(self, va, role):
        sites = self.reserve_sites()
        i = bisect.bisect_left(sites, (va, 0))
        near = sites[i - 8:i] + sites[i:i + 8]
        return (self.only({c for _, c in near}, "reserve copy"),
                "registered do_reserve_and_handle copy used by the 16 nearest outside call sites")

    def resolve(self, va, role):
        kind = role["role"]
        if kind == "panic_slot":
            return self.pinned[role["symbol"]], "pinned RE-002 external slot"
        if kind == "dynamic_slot":
            return self.only(self.im.dynamic[role["symbol"]], "dynamic slot"), "unique R_X86_64_GLOB_DAT slot"
        if kind == "slow_slot":
            return self.slow(role["integer"]), "unique GOT slot of the unique full-body match"
        return getattr(self, kind)(va, role)


def registry_inputs():
    """Registry facts used for placement, frozen so later registrations cannot move the evidence."""
    rows = json.loads((ROOT / "research/byte-windows.json").read_bytes())["windows"]
    return dict(
        excluded_serialization_starts=sorted(r["start"] for r in rows if r.get("component") == "serialization"),
        reserve_copies=sorted(r["start"] for r in rows if RESERVE in r["label"] and r["end"] - r["start"] == 142))


def link(image, facts, bodies, inputs):
    placer = Placer(image, facts, bodies, inputs)
    # All destinations are fixed here, before any measured field except ANCHOR is read.
    plan = {w["start"]: [placer.resolve(w["start"], r) for r in w["relocations"]] for w in facts["windows"]}
    linked, rows = bytearray(), []
    for w in facts["windows"]:
        va, code = w["start"], bytearray(bodies[w["source_offset"]:w["source_offset"] + w["size"]])
        check(sha(code) == w["source_sha256"], "source body")
        check(image.ends[va] == va + w["size"], "complete FDE")
        sites, residual = [], []
        for r, (dest, basis) in zip(w["relocations"], plan[va], strict=True):
            sites.append(dict(offset=r["offset"], role=r["role"], destination=dest and hex(dest), basis=basis))
            if dest is None:
                residual.append({k: r[k] for k in ("offset", "type", "width", "addend")})
            else:
                struct.pack_into("<i", code, r["offset"], dest + r["addend"] - va - r["offset"])
        result = compare(bytes(code), image.body(va), residual)
        check(result["relocation_qualified"] and (residual or result["raw_equal"]), f"{va:#x} differs after placement")
        rows.append(dict(start=hex(va), end=hex(image.ends[va]), bytes=w["size"], symbol=w["symbol"],
                         linked_offset=len(linked), linked_sha256=sha(code), target_sha256=sha(image.body(va)),
                         raw_equal=result["raw_equal"], placed=len(sites) - len(residual),
                         residual=residual, sites=sites))
        linked += code
    raw = [r for r in rows if r["raw_equal"]]
    report = dict(target=dict(path=TARGET, sha256=SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                  summary=dict(windows=len(rows), bytes=len(linked), raw_equal_windows=len(raw),
                               raw_equal_window_bytes=sum(r["bytes"] for r in raw),
                               relocations=sum(len(r["sites"]) for r in rows),
                               placed=sum(r["placed"] for r in rows)),
                  evidence=placer.notes, windows=rows)
    return report, bytes(linked), plan


def controls(image, facts, linked, report, plan):
    """Every placed field must matter, and every rejected alternative must fail."""
    n = dict(shifted=0, bit_flips=0, alternative_locations=0, swapped_slots=0, swapped_writers=0)
    slots = sorted({d for w in facts["windows"] for r, (d, _) in zip(w["relocations"], plan[w["start"]])
                    if r["role"] == "invalid_slot" and d})
    copies = [int(c, 16) for c in next(v for k, v in report["evidence"].items() if k.startswith("location"))["copies"]]
    for w, row in zip(facts["windows"], report["windows"], strict=True):
        va, code = w["start"], linked[row["linked_offset"]:row["linked_offset"] + row["bytes"]]
        goal = image.body(va)

        def rejects(pos, value):
            bad = bytearray(code)
            struct.pack_into("<i", bad, pos, value)
            check(not compare(bytes(bad), goal, row["residual"])["relocation_qualified"], f"accepted {va:#x}+{pos:#x}")
        for r, (dest, _) in zip(w["relocations"], plan[va]):
            if dest is None:
                continue
            pos, bias = r["offset"], r["addend"] - va - r["offset"]
            rejects(pos, dest + 8 + bias)
            n["shifted"] += 1
            for alt, key, role in ((copies, "alternative_locations", "location"), (slots, "swapped_slots", "invalid_slot"),
                                   ((0x5822850, 0x5822b90), "swapped_writers", "varint_encode_u64")):
                if r["role"] == role:
                    for a in alt:
                        if a != dest:
                            rejects(pos, a + bias)
                            n[key] += 1
        bad = bytearray(code)
        bad[0] ^= 1
        check(not compare(bytes(bad), goal, row["residual"])["relocation_qualified"], "bit flip")
        n["bit_flips"] += 1
    return n


def dump(doc):
    return (json.dumps(doc, indent=1) + "\n").encode()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("--check", "--rebuild", "--write"):
        mode.add_argument(flag, action="store_true")
    args = ap.parse_args()
    if args.check:
        facts, bodies = json.loads((HERE / "facts.json").read_bytes()), (HERE / "source-code.bin").read_bytes()
    else:
        with tempfile.TemporaryDirectory() as tmp:
            facts, bodies = facts_from(*build(Path(tmp)))
    image = Image((ROOT / TARGET).read_bytes())
    inputs = registry_inputs() if args.write else json.loads((HERE / "inputs.json").read_bytes())
    report, linked, plan = link(image, facts, bodies, inputs)
    report["controls"] = controls(image, facts, linked, report, plan)
    for name, data in (("inputs.json", dump(inputs)), ("facts.json", dump(facts)), ("source-code.bin", bodies),
                       ("linked-code.bin", linked), ("linked-comparison.json", dump(report))):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, f"{name} differs from committed output")
    print("PASS", "compiler rebuild" if not args.check else "committed bodies", json.dumps(report["summary"]))
    print("rejected controls", json.dumps(report["controls"]))


if __name__ == "__main__":
    main()
