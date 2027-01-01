#!/usr/bin/env python3
"""RE-007 #3916: build the outcome name template expander and the name length check, compare with node #115."""
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPAND = 0x4491460
FUNCS = [
    dict(key="expand", symbol="outcome_names::outcome::expand", start=EXPAND, end=0x44917D5,
         callers=[0x4491C14, 0x4491C38, 0x4491C95, 0x4491CC6]),
    dict(key="validate_names", symbol="outcome_names::outcome::validate_names", start=0x4491BE0, end=0x4491D4B,
         callers=[0x448E999]),
]
BIND = {
    "outcome_names::outcome::expand": ("call", EXPAND),
    "<core::str::pattern::CharSearcher as core::str::pattern::Searcher>::next_match": ("call", 0x43CD290),
    "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>": ("call", 0x43BD910),
    "<outcome_names::m::Map>::get": ("call", 0x3CC63E0),
    "_Unwind_Resume": ("plt", "_Unwind_Resume"),
    "_rjem_malloc": ("got", 0x6355830),
    "_rjem_sdallocx": ("got", 0x635DE30),
    "alloc::raw_vec::handle_error": ("got", 0x141E264),
    "memcpy": ("import", "memcpy"),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return [re.sub(r"\[[0-9a-f]+\]", "", n).split(".llvm.")[0] for n in out.stdout.split("\n")[:len(names)]]


def extract(elf, sym):
    """Body bytes and (offset, type, addend, source name, data) for each relocation."""
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    funcs = {}
    for s in elf.get_section_by_name(".symtab").iter_symbols():
        if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF":
            funcs[(s["st_shndx"], s["st_value"])] = s.name
    raw = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    t = table.get_symbol(r["r_info_sym"])
                    name, data = t.name, b""
                    if t["st_info"]["type"] == "STT_SECTION":
                        held = elf.get_section(t["st_shndx"])
                        at = t["st_value"] + r["r_addend"] + 4
                        if held.name.startswith(".text"):
                            name = funcs[(t["st_shndx"], at)]
                        else:
                            name, data = "data:" + held.name.split("..")[0], held.data()[at:]
                    raw.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name, data))
    raw.sort()
    names = demangle([e[3] for e in raw])
    return body, [(o, t, a, x if x.startswith("data:") else n, d) for (o, t, a, x, d), n in zip(raw, names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE, stderr=subprocess.DEVNULL)
        found = {}
        for obj in sorted(Path(tmp, "release/deps").glob("outcome_names-*.outcome_names.*-cgu.*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for s, name in zip(funcs, demangle([s.name for s in funcs])):
                for f in FUNCS:
                    if name == f["symbol"]:
                        check(f["key"] not in found, "ambiguous " + f["key"])
                        found[f["key"]] = extract(elf, s)
        check(sorted(found) == sorted(f["key"] for f in FUNCS), "missing symbol")
        return found


class Target:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
        rela = self.elf.get_section_by_name(".rela.dyn")
        dynsym = self.elf.get_section(rela["sh_link"])
        self.dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"],
                                    dynsym.get_symbol(r["r_info_sym"]).name if r["r_info_sym"] else "")
                    for r in rela.iter_relocations()}
        plt = self.elf.get_section_by_name(".rela.plt")
        self.jump = {r["r_offset"]: (r["r_info_type"], self.elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name)
                     for r in plt.iter_relocations()}
        text = self.elf.get_section_by_name(".plt")
        self.plt = (text["sh_addr"], text["sh_addr"] + text["sh_size"])

    def read(self, va, size):
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                off = seg["p_offset"] + va - seg["p_vaddr"]
                return self.data[off:off + size]
        raise ValueError("unmapped %x" % va)

    def owner(self, va):
        hits = [(a, b) for a, b in self.fdes.items() if a <= va < b]
        check(len(hits) == 1, "FDE of %x" % va)
        return hits[0]

    def function(self, f):
        check(self.fdes.get(f["start"]) == f["end"], "FDE extent " + f["key"])
        body = self.read(f["start"], f["end"] - f["start"])
        owners = []
        for site in f["callers"]:
            call = self.read(site, 5)
            check(call[0] == 0xE8 and site + 5 + struct.unpack_from("<i", call, 1)[0] == f["start"], "caller %x" % site)
            owners.append(self.owner(site))
        return body, owners

    def fact(self, f, body, edge):
        off, kind, _, name, data = edge
        dst = f["start"] + off + 4 + struct.unpack_from("<i", body, off)[0]
        if name.startswith("data:"):
            check(kind == 2 and len(data) > 0, "data relocation at +%d" % off)
            check(self.read(dst, len(data)) == data, "data bytes at +%d" % off)
            return "%s bytes %r at %x equal" % (name, data.decode(), dst)
        check(name in BIND, "unbound source symbol %s" % name)
        how, want = BIND[name]
        if how == "call":
            check(kind == 4 and dst == want and dst in self.fdes, "call at +%d" % off)
            return "direct call to FDE %x..%x" % (dst, self.fdes[dst])
        if how == "plt":
            stub = self.read(dst, 6)
            check(kind == 4 and self.plt[0] <= dst < self.plt[1] and stub[:2] == b"\xff\x25", "PLT stub at +%d" % off)
            slot = dst + 6 + struct.unpack_from("<i", stub, 2)[0]
            check(self.jump.get(slot) == (7, want), "PLT slot %x" % slot)
            return "PLT stub %x -> GOT %x JUMP_SLOT %s" % (dst, slot, want)
        check(kind == 9, "GOT relocation at +%d" % off)
        typ, addend, sym = self.dyn[dst]
        if how == "got":
            check(typ == 8 and addend == want and want in self.fdes, "GOT slot %x" % dst)
            return "GOT %x -> RELATIVE %x (FDE start)" % (dst, want)
        check(typ == 6 and sym == want, "imported GOT slot %x" % dst)
        return "GOT %x -> GLOB_DAT %s" % (dst, sym)


def compare(f, body, edges, captured, target):
    check(len(body) == len(captured) == f["end"] - f["start"], "extent")
    mask, facts = set(), {}
    for edge in edges:
        off = edge[0]
        check(edge[2] == -4, "addend at +%d" % off)
        check(body[off:off + 4] == bytes(4), "unplaced field at +%d" % off)
        facts[off] = target.fact(f, captured, edge)
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs, facts


def controls(f, body, edges, captured, target):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    masked = {e[0] + k for e in edges for k in range(4)}
    last = max(i for i in range(len(body)) if i not in masked)
    call = next(i for i, e in enumerate(edges) if e[1] == 4)
    got = next(i for i, e in enumerate(edges) if e[1] == 9)
    callee = "_Unwind_Resume" if edges[call][3] != "_Unwind_Resume" else "outcome_names::outcome::expand"
    slot = "_rjem_malloc" if edges[got][3] != "_rjem_malloc" else "memcpy"
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target end", body, edges, flip(captured, last)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(call, edges[call][:3] + (callee, b"")), captured),
             ("other GOT symbol", body, swap(got, edges[got][:3] + (slot, b"")), captured)]
    for d, e in enumerate(edges):
        if e[3].startswith("data:"):
            cases.append(("other string", body, swap(d, e[:4] + (b"x" + e[4][1:],)), captured))
            break
    for label, b, e, c in cases:
        try:
            compare(f, b, e, c, target)
        except ValueError as exc:
            print("rejected", f["key"], label, "-", exc)
        else:
            raise ValueError("control accepted: %s %s" % (f["key"], label))


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    target = Target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    records, bodies = [], b""
    for f in FUNCS:
        captured, owners = target.function(f)
        body, edges = first[f["key"]]
        diffs, facts = compare(f, body, edges, captured, target)
        controls(f, body, edges, captured, target)
        print(f["key"], "object", body.hex())
        print(f["key"], "target", captured.hex())
        bodies += body
        records.append(dict(key=f["key"], component="exchange", start=f["start"], end=f["end"], symbol=f["symbol"],
                            source_sha256=sha(body), target_body_sha256=sha(captured),
                            raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                            differing_offsets=diffs, callers=f["callers"], caller_fdes=[list(o) for o in owners],
                            relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                            bindings=[dict(offset=e[0], source=e[3], target=facts[e[0]]) for e in edges],
                            data_hex={str(e[0]): e[4].hex() for e in edges if e[4]}))
    text = json.dumps(dict(target_sha256=SHA, functions=records), indent=2, sort_keys=True) + "\n"
    print(text, end="")
    for name, content in [("body.bin", bodies), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    for r in records:
        print("%s: %d/%d raw equal, %d/%d outside %d relocation fields" % (
            r["key"], r["raw_equal"], r["end"] - r["start"], r["non_relocation_equal"], r["non_relocation_equal"],
            len(r["relocations"])))


if __name__ == "__main__":
    main()
