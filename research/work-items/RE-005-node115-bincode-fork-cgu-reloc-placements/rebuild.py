#!/usr/bin/env python3
"""RE-005: place the relocations of the dedicated bincode-fork CGU (0x1607c70..0x1609aaa) in node #115.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check     re-derive every destination from the target and relink the committed bodies
  rebuild.py --rebuild   also recompile harness/ offline and require identical facts and bodies
  rebuild.py --write     --rebuild, then write the packet outputs

Compiler output is reduced to facts.json. Destinations follow from those facts, target
metadata and functions outside the CGU. Measured displacements are read only to compare.
The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import functools
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CROSS = runpy.run_path(str(HERE.parent / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py"))
check, sha, dump, compare, Object, Image = (CROSS[k] for k in ("check", "sha", "dump", "compare", "Object", "Image"))
PC32, PLT32, GOTPCREL = 2, 4, 9
TARGET, SHA256 = CROSS["TARGET"], CROSS["SHA256"]

CGU = (0x1607c70, 0x1609aaa)
ALREADY_RAW = 0x1609960     # io::Error drop glue, registered raw-equal under rust-core
DEBUG_REF = "_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h"


# ---------------------------------------------------------------- compiler side

def build(dest):
    shutil.copytree(HERE / "harness", dest / "harness")
    env = dict(os.environ, CARGO_TARGET_DIR=str(dest / "target"), RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "--manifest-path",
                    str(dest / "harness/Cargo.toml")], env=env, check=True, capture_output=True)
    deps = dest / "target/release/deps"
    lib, = deps.glob("app-*.bincode_cgu_lib-*.o")
    return Object(lib.read_bytes()), {p.name: Object(p.read_bytes()) for p in sorted(deps.glob("app-*.o")) if p != lib}


def functions(obj):
    for name, kind, idx, value, size in obj.syms:
        if kind == 2 and idx and value == 0 and size == len(obj.section(idx)):
            yield name, idx


def sections_of(obj, prefix, flags):
    return [i for i, s in enumerate(obj.sh) if s[1] == 1 and s[2] == flags and obj.section_name(i).startswith(prefix)]


def fields(obj, idx):
    return [dict(offset=o, type=k, width=4, addend=a) for o, k, a, _ in sorted(obj.rel[idx])]


def facts_from(lib, others):
    rodata, relro = sections_of(lib, ".rodata", 2), sections_of(lib, ".data.rel.ro", 3)
    symbol = {idx: name for name, idx in functions(lib)}

    def pointee(rel):
        name, _, idx, value, _ = lib.syms[rel[3]]
        if idx == 0:
            return dict(external=name)
        at = value + rel[2]
        if idx in symbol:
            check(at == 0, "function start")
            return dict(function=symbol[idx])
        section = lib.section_name(idx)             # a name, possibly inside a merged constant section
        check(section.startswith(".rodata"), "pointer into read-only data")
        end = at + int(section[11:]) if section.startswith(".rodata.cst") else None
        return dict(text=lib.section(idx)[at:end].hex())

    def role(rel):
        off, kind, add, sym = rel
        name, _, idx, value, _ = lib.syms[sym]
        check(add == -4 or idx, "external addend")
        if kind == GOTPCREL or name == "_Unwind_Resume":
            return dict(role="pinned_slot", symbol=name)
        if idx == 0:
            check(kind == PC32 and name.startswith("anon."), f"undefined {name}")
            return dict(role="core_data", symbol=name)
        at = value + add + 4
        if idx in symbol:
            check(at == 0, "function start")
            return dict(role="function", symbol=symbol[idx])
        if idx in rodata:
            check(at == 0, "section start")
            return dict(role="rodata", section=rodata.index(idx))
        if idx in relro:
            check(at == 0, "section start")
            return dict(role="relro", section=relro.index(idx))
        section = lib.section_name(idx)
        if section.startswith(".rodata.cst"):
            size = int(section[11:])
            return dict(role="constant", size=size, content=lib.section(idx)[at:at + size].hex())
        check(section == ".rodata.str1.1", f"unclassified {section}")
        raw = lib.section(idx)
        return dict(role="c_string", content=raw[at:raw.index(b"\0", at) + 1].hex())

    bodies, rows = bytearray(), []
    for name, idx in functions(lib):
        if "force_drop" in name:
            continue
        body = lib.section(idx)
        rels = [dict(f, **role(r)) for f, r in zip(fields(lib, idx), sorted(lib.rel[idx]), strict=True)]
        rows.append(dict(symbol=name, size=len(body), source_offset=len(bodies), source_sha256=sha(body), relocations=rels))
        bodies += body

    layout = []
    for i in rodata:
        cells = lib.rel[i]
        row = dict(align=lib.sh[i][8], content=lib.section(i).hex())
        if cells:
            owner, = {symbol[lib.syms[c[3]][2]] for c in cells}
            row = dict(align=lib.sh[i][8], owner=owner, labels=[lib.syms[c[3]][3] + c[2] - c[0] for c in sorted(cells)])
        layout.append(row)
    tables = [dict(size=len(lib.section(i)), content=lib.section(i).hex(),
                   pointers=[dict(offset=r[0], **pointee(r)) for r in sorted(lib.rel[i])]) for i in relro]

    # Functions in core/std objects that use the same core-private data or external symbols.
    need = {r["symbol"] for w in rows for r in w["relocations"] if r["role"] == "core_data"}
    content, peers = {}, []
    for obj in others.values():
        for name, _, idx, value, size in obj.syms:
            if name in need and idx:
                check(name not in content, "one definition")
                content[name] = None if obj.rel[idx] else obj.section(idx)[value:value + size].hex()
        for name, idx in functions(obj):
            rels = sorted(obj.rel[idx])
            if len(obj.section(idx)) >= 32 and all(r[1] in (PC32, PLT32, GOTPCREL) for r in rels):
                uses = [dict(offset=r[0], addend=r[2], symbol=obj.syms[r[3]][0]) for r in rels if obj.syms[r[3]][0] in need]
                if uses:
                    peers.append(dict(symbol=name, body=obj.section(idx).hex(), relocations=fields(obj, idx), uses=uses))
    check(set(content) == need, "core data definitions")
    return dict(functions=rows, rodata=layout, relro=tables, core_data=dict(sorted(content.items())),
                peers=sorted(peers, key=lambda p: (p["symbol"], p["body"]))), bytes(bodies)


# ------------------------------------------------------------------ target side

class Placer:
    def __init__(self, image, facts, bodies):
        self.im, self.facts, self.notes = image, facts, {}
        self.rows = {f["symbol"]: f for f in facts["functions"]}
        self.src = {f["symbol"]: bodies[f["source_offset"]:f["source_offset"] + f["size"]] for f in facts["functions"]}
        raw = (ROOT / CROSS["SLOTS"]).read_bytes()
        check(sha(raw) == CROSS["SLOTS_SHA256"], "pinned slots")
        self.pinned = {n: a for _, n, a in json.loads(raw)["bindings"]}

    def only(self, values, what):
        values = sorted(set(values))
        check(len(values) == 1, f"{what}: {[hex(v) for v in values]}")
        return values[0]

    def read(self, name, va, size):
        o = self.im.off(va, name)
        return self.im.data[o:o + size]

    @functools.cached_property
    def homes(self):
        """Complete FDEs of this CGU equal to each compiled body outside its relocation fields."""
        out = {s: [a for a in self.im.hits(self.src[s], f["relocations"]) if CGU[0] <= a < CGU[1]]
               for s, f in self.rows.items()}
        covered = sorted({a for v in out.values() for a in v})
        check(covered == [a for a in self.im.starts if CGU[0] <= a < CGU[1]] and len(covered) == len(out), "CGU census")
        return out

    def function_va(self, symbol):
        """Two formatters have equal bodies; the one a vtable names is fixed by that vtable."""
        homes = self.homes[symbol]
        if len(homes) == 1:
            return homes[0]
        twins = [s for s in self.homes if self.homes[s] == homes]
        check(len(twins) == len(homes) == 2, "twin formatters")
        named = {s: self.only((self.im.relative[a + p["offset"]] for a, t in zip(self.relro, self.facts["relro"])
                               for p in t["pointers"] if p.get("function") == s), s)
                 for s in twins if any(p.get("function") == s for t in self.facts["relro"] for p in t["pointers"])}
        check(len(named) == 1, "one twin has a vtable")
        (first, va), = named.items()
        self.notes["twin_formatters"] = dict(vtable=[first, hex(va)])
        return va if symbol == first else self.only(set(homes) - {va}, symbol)

    @functools.cached_property
    def rodata(self):
        """Lay the compiled sections out after the one jump table that decodes to this CGU."""
        table = self.facts["rodata"][0]
        home, labels = self.function_va(table["owner"]), table["labels"]
        cell = lambda t: struct.pack(f"<{len(labels)}i", *(home + x - t for x in labels))
        base = self.only((t for t in self.im._fields(".rodata", home + labels[0]) if t % 4 == 0
                          and self.read(".rodata", t, 4 * len(labels)) == cell(t)), "jump table")
        out, at = [], base
        for s in self.facts["rodata"]:
            at += -at % s["align"]
            raw = cell(at) if "labels" in s else bytes.fromhex(s["content"])
            check(self.read(".rodata", at, len(raw)) == raw, f"rodata section {len(out)}")
            out.append(at)
            at += len(raw)
        self.notes["rodata_block"] = [hex(base), hex(at)]
        return out

    @functools.cached_property
    def relro(self):
        """Match every compiled vtable and pointer table by content and decoded pointers."""
        s, ro = self.im.sec[".data.rel.ro"], self.im.sec[".rodata"]
        users = defaultdict(list)
        for a, v in self.im.relative.items():
            users[v].append(a)

        def agrees(at, t):
            raw, expect = bytearray(bytes.fromhex(t["content"])), {}
            for p in t["pointers"]:
                have = self.im.relative.get(at + p["offset"])
                if have is None:
                    return False
                if "function" in p and have not in self.homes[p["function"]]:
                    return False
                if "text" in p:
                    # The linker may share short names; compare the text, not the address.
                    name = bytes.fromhex(p["text"])
                    if not ro["address"] <= have < ro["address"] + ro["size"] or \
                            self.read(".rodata", have, len(name)) != name:
                        return False
                expect[p["offset"]] = have
            plain = [i for i in range(0, t["size"], 8) if i not in expect]
            return all(self.read(".data.rel.ro", at + i, 8) == bytes(raw[i:i + 8]) and at + i not in self.im.relative
                       for i in plain)
        found = []
        for t in self.facts["relro"]:
            lead = next((p for p in t["pointers"] if "function" in p), None)
            if lead:
                starts = {a - lead["offset"] for va in self.homes[lead["function"]] for a in users[va]}
            else:
                starts = {a - t["pointers"][0]["offset"] for a in self.im.relative
                          if s["address"] <= a < s["address"] + s["size"] - t["size"]
                          and a + 8 in self.im.relative and a + t["size"] - 8 in self.im.relative}
            found.append(sorted(a for a in starts if s["address"] <= a and agrees(a, t)))
        # Equal records (the usize and u64 formatters fold together) keep their object order.
        out, taken = [], set()
        for i, c in enumerate(found):
            same = [j for j, d in enumerate(found) if d == c]
            check(len(c) == len(same), f"relro table {i}: {[hex(a) for a in c]} for {same}")
            out.append(c[same.index(i)])
        check(len(set(out)) == len(out), "distinct tables")
        ends = [a + t["size"] for a, t in zip(out, self.facts["relro"])]
        check(max(ends) - min(out) == sum(t["size"] for t in self.facts["relro"]), "contiguous relro block")
        self.notes["relro_block"] = [hex(min(out)), hex(max(ends))]
        self.notes["relro_order"] = [hex(a) for a in out]
        self.notes["relro_equal_records"] = sorted({tuple(hex(a) for a in c) for c in found if len(c) > 1})
        return out

    @functools.cached_property
    def core_data(self):
        votes = defaultdict(lambda: defaultdict(set))
        for p in self.facts["peers"]:
            for a in self.im.hits(bytes.fromhex(p["body"]), p["relocations"]):
                if not CGU[0] <= a < CGU[1]:
                    for u in p["uses"]:
                        d = struct.unpack_from("<i", self.im.body(a), u["offset"])[0]
                        votes[u["symbol"]][a + u["offset"] - u["addend"] + d].add(a)
        out = {}
        for symbol, content in self.facts["core_data"].items():
            raw = bytes.fromhex(content) if content is not None else None
            ok = {v: len(n) for v, n in votes[symbol].items() if raw is None or self.read(".rodata", v, len(raw)) == raw}
            out[symbol] = self.only(ok, symbol)
            self.notes.setdefault("core_data", {})[symbol.split(".llvm")[0].rsplit(".", 1)[1]] = dict(
                destination=hex(out[symbol]), outside_functions=ok[out[symbol]], content=content if raw is None or len(raw) < 20 else sha(raw))
        return out

    @functools.cached_property
    def pools(self):
        """Extents of the linker's merged constants, from pointers in .data.rel.ro string and Location records."""
        s, ro, spans = self.im.sec[".data.rel.ro"], self.im.sec[".rodata"], defaultdict(set)
        for a, v in self.im.relative.items():
            if s["address"] <= a < s["address"] + s["size"] - 24 and a + 8 not in self.im.relative \
                    and ro["address"] <= v < ro["address"] + ro["size"]:
                n, line, col = struct.unpack("<QII", self.read(".data.rel.ro", a + 8, 16))
                if n in (4, 8) and v % n == 0:
                    spans[n].add(v)
                if 8 < n < 200 and 0 < line < 1 << 16 and 0 < col < 1 << 10 and \
                        self.read(".rodata", v, n + 1).endswith(b".rs\0"):
                    spans["str"].add(v)
        for n in (4, 8):
            run = sorted(spans[n])
            check(all(b - a <= 0x100 for a, b in zip(run, run[1:])), f"one {n}-byte constant cluster")
        out = {k: (min(v), max(v)) for k, v in spans.items()}
        self.notes["pools"] = {str(k): [hex(a), hex(b), len(spans[k])] for k, (a, b) in out.items()}
        return out

    def in_pool(self, pool, pattern, align, lead=0):
        lo, hi = self.pools[pool]
        o, end, out = self.im.off(lo, ".rodata"), self.im.off(hi, ".rodata") + len(pattern), []
        pos = self.im.data.find(pattern, o, end)
        while pos != -1:
            va = lo + pos - o + lead
            if va % align == 0:
                out.append(va)
            pos = self.im.data.find(pattern, pos + 1, end)
        return self.only(out, f"constant {pattern!r}")

    def resolve(self, r):
        role = r["role"]
        if role == "pinned_slot":
            return self.pinned[r["symbol"]]
        if role == "core_data":
            return self.core_data[r["symbol"]]
        if role == "function":
            return self.function_va(r["symbol"])
        if role == "rodata":
            return self.rodata[r["section"]]
        if role == "relro":
            return self.relro[r["section"]]
        raw = bytes.fromhex(r["content"])
        if role == "constant":
            return self.in_pool(r["size"], raw, r["size"])
        return self.in_pool("str", b"\0" + raw, 1, lead=1)


def link(image, facts, bodies):
    placer = Placer(image, facts, bodies)
    plan = {f["symbol"]: [placer.resolve(r) for r in f["relocations"]] for f in facts["functions"]
            if placer.homes[f["symbol"]] != [ALREADY_RAW]}
    linked, rows = bytearray(), []
    for f in facts["functions"]:
        va = placer.function_va(f["symbol"])
        if va == ALREADY_RAW:
            continue
        code = bytearray(bodies[f["source_offset"]:f["source_offset"] + f["size"]])
        check(sha(code) == f["source_sha256"], "source body")
        for r, dest in zip(f["relocations"], plan[f["symbol"]], strict=True):
            struct.pack_into("<i", code, r["offset"], dest - 4 - va - r["offset"])
        result = compare(bytes(code), image.body(va), [])
        check(result["raw_equal"], f"{va:#x} differs after placement")
        rows.append(dict(start=hex(va), end=hex(image.ends[va]), bytes=f["size"], symbol=f["symbol"],
                         linked_sha256=sha(code), target_sha256=sha(image.body(va)), raw_equal=True,
                         sites=[dict(offset=r["offset"], role=r["role"], destination=hex(d))
                                for r, d in zip(f["relocations"], plan[f["symbol"]])], code=bytes(code)))
    rows.sort(key=lambda r: int(r["start"], 16))
    for r in rows:
        r["linked_offset"] = len(linked)
        linked += r.pop("code")
    report = dict(target=dict(path=TARGET, sha256=SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                  summary=dict(windows=len(rows), raw_equal_windows=len(rows), bytes=len(linked),
                               placed=sum(len(r["sites"]) for r in rows)),
                  evidence=placer.notes, windows=rows)
    return report, bytes(linked)


def controls(image, report, linked):
    n = dict(shifted=0, other_destinations=0, bit_flips=0)
    every = defaultdict(set)
    for w in report["windows"]:
        for s in w["sites"]:
            every[s["role"]].add(int(s["destination"], 16))
    for w in report["windows"]:
        va, code = int(w["start"], 16), linked[w["linked_offset"]:w["linked_offset"] + w["bytes"]]
        goal = image.body(va)
        for s in w["sites"]:
            dest = int(s["destination"], 16)
            for key, alts in (("shifted", {dest + 8}), ("other_destinations", every[s["role"]] - {dest})):
                for alt in alts:
                    bad = bytearray(code)
                    struct.pack_into("<i", bad, s["offset"], alt - 4 - va - s["offset"])
                    check(not compare(bytes(bad), goal, [])["raw_equal"], "accepted a wrong destination")
                    n[key] += 1
        bad = bytearray(code)
        bad[0] ^= 1
        check(not compare(bytes(bad), goal, [])["raw_equal"], "accepted a bit flip")
        n["bit_flips"] += 1
    return n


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
    report, linked = link(image, facts, bodies)
    report["controls"] = controls(image, report, linked)
    for name, data in (("facts.json", dump(facts)), ("source-code.bin", bodies),
                       ("linked-code.bin", linked), ("linked-comparison.json", dump(report))):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, f"{name} differs from committed output")
    print("PASS", "compiler rebuild" if not args.check else "committed bodies", json.dumps(report["summary"]))
    print("rejected controls", json.dumps(report["controls"]))


if __name__ == "__main__":
    main()
