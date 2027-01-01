#!/usr/bin/env python3
"""RE-007 #3916: build the HIP-3 DEX user switch (node #115 0x448cd50) and compare it with node #115."""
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

CRATE = ROOT / "src/node115-dex-registry-user-switch"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
F = dict(key="dex_user_switch", symbol="dex_registry_user_switch::set_user",
         start=0x448CD50, end=0x448D086, got_callers=[0x2C4D884, 0x55B89B4, 0x55B9984])
BIND = {
    '<alloc::collections::vec_deque::VecDeque<([u8; 20], core::option::Option<(bool, bool)>)>>::binary_search_by::<<base::l1_map::L1Map<[u8; 20], core::option::Option<(bool, bool)>>>::contains_key::{closure#0}>':
        ('call', 0x455ADA0),
    '<alloc::collections::vec_deque::VecDeque<([u8; 20], core::option::Option<(bool, bool)>)>>::binary_search_by::<<base::l1_map::L1Map<[u8; 20], core::option::Option<(bool, bool)>>>::get_mut::{closure#0}>':
        ('call', 0x455ADA0),
    '<base::l1_map::Entry<[u8; 20], core::option::Option<(bool, bool)>>>::or_default':
        ('call', 0x3F16E60),
    '<base::l1_map::L1Map<[u8; 20], core::option::Option<(bool, bool)>>>::entry':
        ('call', 0x3CD1190),
    '_rjem_malloc':
        ('got', 0x6355830),
    'alloc::raw_vec::handle_error':
        ('got', 0x141E264),
    'memcmp':
        ('gotsym', 'memcmp'),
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
                        if held.name.startswith(".text."):
                            name = held.name[len(".text."):]
                        else:
                            raise ValueError("data section " + held.name)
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
        subprocess.run(cmd, check=True, env=env, cwd=CRATE, stderr=subprocess.DEVNULL)
        found = []
        for obj in sorted(Path(tmp, "release/deps").glob("dex_registry_user_switch-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for s, name in zip(funcs, demangle([s.name for s in funcs])):
                if name == F["symbol"]:
                    found.append(extract(elf, s))
        check(len(found) == 1, "function objects: %d" % len(found))
        if os.environ.get("DUMP"):
            for e in found[0][1]:
                print("edge", e[:4])
        return found[0]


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
        for site in f["got_callers"]:
            call = self.read(site, 6)
            check(call[:2] == b"\xff\x15", "indirect call at %x" % site)
            slot = site + 6 + struct.unpack_from("<i", call, 2)[0]
            check(self.dyn.get(slot, (0, 0, ""))[:2] == (8, f["start"]), "GOT slot %x of caller %x" % (slot, site))
            owners.append(self.owner(site))
        return body, owners

    def fact(self, f, body, edge):
        off, kind, addend, name, data = edge
        dst = f["start"] + off + 4 + struct.unpack_from("<i", body, off)[0]
        check(addend == -4, "addend at +%d" % off)
        check(name in BIND, "unbound source symbol %s" % name)
        how, want = BIND[name]
        if how == "call":
            check(kind == 4 and dst == want and dst in self.fdes, "call at +%d" % off)
            return "direct call to FDE %x..%x" % (dst, self.fdes[dst])
        check(kind == 9 and dst in self.dyn, "GOT relocation at +%d" % off)
        typ, add, sym = self.dyn[dst]
        if how == "gotsym":
            check(typ == 6 and sym == want, "GOT slot %x symbol" % dst)
            return "GOT %x -> GLOB_DAT %s" % (dst, want)
        check(typ == 8 and add == want and want in self.fdes, "GOT slot %x" % dst)
        return "GOT %x -> RELATIVE %x (FDE start)" % (dst, want)


def compare(f, body, edges, captured, target):
    check(len(body) == len(captured) == f["end"] - f["start"], "extent")
    mask, facts = set(), {}
    for edge in edges:
        off = edge[0]
        check(body[off:off + 4] == bytes(4), "unplaced field at +%d" % off)
        facts[off] = target.fact(f, captured, edge)
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    rest = sorted(set(diffs) - mask)
    check(rest == [], "difference outside relocation fields: %s" % [hex(i) for i in rest])
    return diffs, facts


def controls(f, body, edges, captured, target):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    masked = {e[0] + k for e in edges for k in range(4)}
    last = max(i for i in range(len(body)) if i not in masked)
    call = next(i for i, e in enumerate(edges) if e[1] == 4)
    callee = next(n for n, (how, w) in BIND.items() if how == "call" and w != BIND[edges[call][3]][1])
    got = next(i for i, e in enumerate(edges) if e[1] == 9)
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target end", body, edges, flip(captured, last)), ("short", body[:-1], edges, captured),
             ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(call, edges[call][:3] + (callee, b"")), captured),
             ("other GOT symbol", body, swap(got, edges[got][:3] + ("other_symbol", b"")), captured),
             ("Ok tag byte", body, edges, captured[:0x30f] + bytes([captured[0x30f] ^ 1]) + captured[0x310:])]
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
    body, edges = first
    captured, owners = target.function(F)
    diffs, facts = compare(F, body, edges, captured, target)
    controls(F, body, edges, captured, target)
    print(F["key"], "object", body.hex())
    print(F["key"], "target", captured.hex())
    n = len(body)
    relocs = []
    for o, t, a, *_ in edges:
        r = {"offset": o, "width": 4, "kind": t, "addend": a, "start": F["start"], "end": F["end"],
             "source_offset": 0, "source_body_sha256": sha(body)}
        relocs.append(r)
    record = dict(key=F["key"], component="dex-registry", start=F["start"], end=F["end"], symbol=F["symbol"],
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=n - len(diffs), non_relocation_equal=n - 4 * len(edges),
                  differing_offsets=diffs, got_callers=F["got_callers"],
                  caller_fdes=[list(o) for o in owners], relocations=relocs,
                  bindings=[dict(offset=e[0], source=e[3], target=facts[e[0]]) for e in edges])
    text = json.dumps(dict(target_sha256=SHA, functions=[record]), indent=2, sort_keys=True) + "\n"
    print(text, end="")
    for name, content in [("body.bin", body), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    print("%s: %d/%d raw equal; %d/%d outside %d relocation fields" % (
        F["key"], record["raw_equal"], n, record["non_relocation_equal"], n - 4 * len(edges), len(edges)))


if __name__ == "__main__":
    main()
