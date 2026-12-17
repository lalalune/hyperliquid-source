#!/usr/bin/env python3
"""Static #115 comparison of Clone for a four-variant enum of (u64, String or Option<String>) at 0x5b5b5f0.
Only cargo/rustc/cc run; the captured ELF is read, never executed, and the harness is never run."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"]
TARGET = 0x5b5b5f0
SYMBOL = "pair..X$u20$as$u20$core..clone..Clone$GT$5clone"
CALLERS = [0x5b3ead0]  # the only direct call site in .text
OFFSETS = [51, 94, 121, 186, 213, 266, 293, 317, 344, 480]
JUMP_TABLE = 51
SIBLING_CALL = 0x5b3fc9c  # call to the registered consensus window 0x5b5c100
CASES = 4  # enum variants; the jump table has one entry per variant


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    def __init__(self, data):
        self.data = data
        check(data[:6] == b"\x7fELF\x02\x01", "ELF64 LE")
        self.s = dict((s["name"], s) for s in sections(data))

    def sec(self, name):
        s = self.s[name]
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def read(self, va, n):
        for s in self.s.values():
            if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"] and s["name"] != ".bss":
                p = s["offset"] + va - s["address"]
                return self.data[p:p + n]
        raise ValueError(hex(va))

    def strtab(self, tab, off):
        return tab[off:tab.index(0, off)].decode()

    def symbols(self):
        sym, names = self.sec(".symtab"), self.sec(".strtab")
        out = []
        for off in range(0, len(sym), 24):
            name, info, _, ndx, val, size = struct.unpack_from("<IBBHQQ", sym, off)
            out.append((self.strtab(names, name), info & 15, val, size))
        return out

    def dynamic(self):
        """Map each .rela.dyn/.rela.plt slot to (type, dynamic symbol name or None, addend)."""
        dynsym, dynstr = self.sec(".dynsym"), self.sec(".dynstr")
        slots = dict()
        for rel in (".rela.dyn", ".rela.plt"):
            if rel not in self.s:
                continue
            for va, info, add in struct.iter_unpack("<QQq", self.sec(rel)):
                kind, idx = info & 0xffffffff, info >> 32
                name = self.strtab(dynstr, struct.unpack_from("<I", dynsym, idx * 24)[0]) if idx else None
                slots[va] = (kind, name, add)
        return slots


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        ws = Path(tmp) / "harness"
        shutil.copytree(HERE / "harness", ws)
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "target"))
        env.pop("RUSTFLAGS", None)
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        subprocess.run(BUILD, cwd=ws, env=env, check=True)
        return (Path(tmp) / "target/release/pair").read_bytes()


def function(elf, token):
    m = [(n, v, s) for n, k, v, s in elf.symbols() if k == 2 and token in n]
    check(len(m) == 1, (token, m))
    return m[0]


def relocs(elf, va, n):
    """Relocations kept by --emit-relocs inside the function; section symbols are named by what they hit."""
    symtab = elf.symbols()
    out = []
    for off, info, add in struct.iter_unpack("<QQq", elf.sec(".rela.text")):
        if va <= off < va + n:
            name, kind, value, _ = symtab[info >> 32]
            section_relative = kind == 3
            if section_relative:
                dest = value + add + 4
                hit = [f for f, k, v, s in symtab if k == 2 and v == dest and s]
                name = hit[0] if len(hit) == 1 else "section+%d" % add
            out.append(dict(offset=off - va, type=info & 0xffffffff, width=4, addend=add, symbol=name,
                            section_relative=section_relative))
    return sorted(out, key=lambda r: r["offset"])


def windows():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    rows = list(reg.get("windows", []))
    for shard in reg["shards"]:
        rows += json.loads((ROOT / shard).read_text())["windows"]
    return [w for w in rows if w.get("target", "node115") == "node115"]


def registered(start):
    hit = [w for w in windows() if int(w["start"]) == start]
    return hit[0] if len(hit) == 1 else None


def pc_dest(va, body, off):
    return va + off + 4 + struct.unpack_from("<i", body, off)[0]


def got_meaning(elf, slots, slot):
    kind, name, add = slots[slot]
    check(kind in (6, 8), ("GOT slot", hex(slot), kind))
    return ("GLOB_DAT", name) if kind == 6 else ("RELATIVE", add)


def destinations(target, tslots, actual, elf, hva, body, rel):
    """Decode every relocation field on both sides and require the same meaning."""
    hslots = elf.dynamic()
    hnames = dict((v, n) for n, k, v, s in elf.symbols() if k == 2 and s)
    notes = []
    for r in rel:
        off, sym = r["offset"], r["symbol"]
        td, hd = pc_dest(TARGET, actual, off), pc_dest(hva, body, off)
        if off == JUMP_TABLE:
            te = [td + struct.unpack_from("<i", target.read(td + 4 * i, 4))[0] - TARGET for i in range(CASES)]
            he = [hd + struct.unpack_from("<i", elf.read(hd + 4 * i, 4))[0] - hva for i in range(CASES)]
            check(te == he and all(0 < e < len(actual) for e in te), ("jump table", te, he))
            notes.append("+%d lea jump table: #115 %#x, %d entries -> function offsets %s, equal to the harness table"
                         % (off, td, CASES, te))
            continue
        check(r["type"] in (9, 41, 42), ("unexpected relocation", r))
        hg, tg = got_meaning(elf, hslots, hd), got_meaning(target, tslots, td)
        hname = hg[1] if hg[0] == "GLOB_DAT" else hnames.get(hg[1], "")
        check(hname == sym, ("harness GOT", off, hg, sym))
        if tg[0] == "GLOB_DAT":
            check(tg[1] == sym, ("target GLOB_DAT", off, tg, sym))
            notes.append("+%d call [GOT %#x] GLOB_DAT %s, same symbol in the harness" % (off, td, sym))
        else:
            w = registered(tg[1])
            check(w is not None and w["label"].endswith(sym), ("target RELATIVE", off, hex(tg[1]), sym))
            notes.append("+%d call [GOT %#x] RELATIVE -> %#x registered as %s (%s); harness: %s"
                         % (off, td, tg[1], w["id"], w["label"].split()[-1][-60:], sym))
    return notes



def main():
    target = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(sha(target.data) == SHA, "node 115 SHA-256")
    ends = dict((f["start"], f["end"]) for f in eh_frame_records(target.data)[1])
    target.fde_starts = set(ends)
    actual = target.read(TARGET, ends[TARGET] - TARGET)
    tslots = target.dynamic()
    for site in CALLERS:
        insn = target.read(site, 5)
        check(insn[0] == 0xE8 and site + 5 + struct.unpack("<i", insn[1:])[0] == TARGET, "caller %x" % site)
    host_fn = [a for a in ends if a <= CALLERS[0] < ends[a]]
    check(host_fn == [0x5b3ea20] and 0x5b3ea20 <= SIBLING_CALL < ends[0x5b3ea20], "enclosing caller FDE")
    check(target.read(SIBLING_CALL, 1) == b"\xe8" and pc_dest(SIBLING_CALL, target.read(SIBLING_CALL, 5), 1) == 0x5b5c100,
          "sibling call")
    print("caller %#x and the call to registered 0x5b5c100 at %#x share FDE 0x5b3ea20..%#x" % (CALLERS[0], SIBLING_CALL, ends[0x5b3ea20]))
    print("#115 FDE %#x..%#x (%d B), direct caller %s" % (TARGET, ends[TARGET], len(actual), ",".join(map(hex, CALLERS))))
    elf, elf2 = Elf(build()), Elf(build())
    name, va, size = function(elf, SYMBOL)
    body = elf.read(va, size)
    n2, va2, s2 = function(elf2, SYMBOL)
    check(elf2.read(va2, s2) == body and n2 == name, "two cargo builds differ in the function body")
    check(len(body) == len(actual), (len(body), len(actual)))
    rel = relocs(elf, va, size)
    check([r["offset"] for r in rel] == OFFSETS, ("relocation offsets", rel))
    check(relocs(elf2, va2, s2) == rel, "two builds differ in relocations")
    print("host %s at %#x, %d B, raw body %s" % (name, va, size, body.hex()))
    for r in rel:
        print("host reloc +%d type %d addend %d %s%s" % (r["offset"], r["type"], r["addend"], r["symbol"][:90],
                                                       " (section-relative)" if r["section_relative"] else ""))
    fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in rel]
    result = compare(body, actual, fields)
    check(result["relocation_qualified"], result)
    masked = set(o for r in fields for o in range(r["offset"], r["offset"] + 4))
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        check(compare(bytes(bad), actual, fields)["relocation_qualified"] == (i in masked), ("mutation", i))
    print("mutation controls: %d single-bit flips; only the %d relocation-field bytes are tolerated" % (len(body), len(masked)))
    notes = destinations(target, tslots, actual, elf, va, body, rel)
    for n in notes:
        print(n)
    print("live %x %d B: non-relocation %d/%d equal, raw %d/%d, relocation-qualified" % (
        TARGET, len(actual), result["equal_non_relocation_bytes"], result["non_relocation_bytes"],
        result["raw_equal_bytes"], result["bytes"]))
    archived = bytearray(body)
    for o in masked:
        archived[o] = 0
    archived = bytes(archived)
    arch_fields = [dict(f, addend=0 if r["section_relative"] else f["addend"]) for f, r in zip(fields, rel)]
    arch = compare(archived, actual, arch_fields)
    check(arch["relocation_qualified"] and arch["equal_non_relocation_bytes"] == result["equal_non_relocation_bytes"],
          "archived comparison")
    print("archived body (relocation fields zeroed): %s, raw %d/%d" % (sha(archived), arch["raw_equal_bytes"], arch["bytes"]))
    harness = dict((str(p.relative_to(HERE)), sha(p.read_bytes()))
                   for p in sorted((HERE / "harness").rglob("*")) if p.is_file())
    record = dict(name="Clone for a four-variant enum of (u64, String or Option<String>) (%x)" % TARGET, start=TARGET,
                  end=TARGET + len(actual), source_symbol=name.split("17h")[0], source_offset=0,
                  source_body_sha256=sha(archived), target_body_sha256=sha(actual),
                  source_note="harness body with the 10 relocation fields zeroed; section-relative addends recorded as 0",
                  direct_callers=[hex(c) for c in CALLERS], destinations=notes, comparison=arch,
                  relocations=arch_fields)
    doc = dict(target_sha256=SHA, build=BUILD,
               profile="release, lto=thin, codegen-units=1, opt-level 3, overflow-checks; jemalloc ABI stub as shared object",
               harness_sha256=harness, records=[record])
    outputs = dict([("records.json", (json.dumps(doc, indent=2) + "\n").encode()), ("bodies.bin", archived)])
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS 1 window, %d B, two builds, 10 relocation destinations decoded on both sides, mutation controls" % len(body))


if __name__ == "__main__":
    main()
