#!/usr/bin/env python3
"""Static #115 comparison of a derived Clone for {String, 0xb0-byte field} at 0x5b5c100.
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
TARGET = 0x5b5c100
SYMBOL = "Pair$u20$as$u20$core..clone..Clone$GT$5clone"
OPAQUE = "Opaque176$u20$as$u20$core..clone..Clone$GT$5clone"
FIELD_CLONE = 0x5b5ce60  # out-of-line clone of the 0xb0-byte field; identity not established
CALLERS = [0x5b3fc9c]  # the single direct call site (inside a large enum Clone)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    def __init__(self, data):
        self.data = data
        check(data[:6] == b"\x7fELF\x02\x01", "ELF64 LE")
        self.s = {s["name"]: s for s in sections(data)}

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

    def dynamic_slots(self):
        dynsym, dynstr = self.sec(".dynsym"), self.sec(".dynstr")
        slots = {}
        for rel in (".rela.dyn", ".rela.plt"):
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
    symtab = elf.symbols()
    out = []
    for off, info, add in struct.iter_unpack("<QQq", elf.sec(".rela.text")):
        if va <= off < va + n:
            name, kind, value, _ = symtab[info >> 32]
            if kind == 3:  # section symbol: name the function the PC-relative field lands on
                dest = value + add + 4
                hit = [f for f, k, v, s in symtab if k == 2 and v == dest and s]
                check(len(hit) == 1, ("section-relative call", hex(dest), hit))
                name = hit[0]
            out.append(dict(offset=off - va, type=info & 0xffffffff, width=4, addend=add, symbol=name))
    return sorted(out, key=lambda r: r["offset"])


def registered_label(start):
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    for shard in reg["shards"]:
        for w in json.loads((ROOT / shard).read_text())["windows"]:
            if w["start"] == start and w.get("target", "node115") == "node115":
                return w["label"]
    return None


def destination(target, slots, actual, r):
    """Decode the target's own field and check that it names the harness symbol."""
    p = TARGET + r["offset"]
    dest = p + 4 + struct.unpack_from("<i", actual, r["offset"])[0]
    sym = r["symbol"]
    if r["type"] in (9, 41, 42):  # GOT-indirect call
        kind, name, add = slots[dest]
        if kind == 8:
            label = registered_label(add)
            want = "handle_error" if "12handle_error" in sym else sym
            check(label is not None and label.endswith(want), (sym, hex(dest), label))
            return dest, "GOT %x -> %x registered as %s" % (dest, add, label[-60:])
        check(kind == 6 and name == sym, (sym, hex(dest), kind, name))
        return dest, "GOT %x GLOB_DAT %s" % (dest, name)
    check(r["type"] in (2, 4), (sym, r))
    if OPAQUE in sym:
        check(dest == FIELD_CLONE and dest in target.fde_starts, (sym, hex(dest)))
        return dest, "call %x (complete FDE; out-of-line clone of the 0xb0-byte field, identity not established)" % dest
    stub = target.read(dest, 6)
    check(stub[:2] == b"\xff\x25", (sym, "PLT stub", hex(dest)))
    slot = dest + 6 + struct.unpack_from("<i", stub, 2)[0]
    kind, name, _ = slots[slot]
    check(kind == 7 and name == sym, (sym, hex(slot), kind, name))
    return dest, "PLT %x -> JUMP_SLOT %x %s" % (dest, slot, name)


def check_host_link(elf, va, body, rel):
    """Check the live harness displacements against its own symbols, independently of #115."""
    slots = elf.dynamic_slots()
    text = elf.s[".text"]["address"]
    for r in rel:
        off, sym = r["offset"], r["symbol"]
        dest = va + off + 4 + struct.unpack_from("<i", body, off)[0]
        if OPAQUE in sym:
            check(dest == text + r["addend"] + 4 == function(elf, OPAQUE)[1], "host field clone")
        elif sym == "_Unwind_Resume":
            stub = elf.read(dest, 6)
            check(stub[:2] == b"\xff\x25", "host PLT")
            slot = dest + 6 + struct.unpack_from("<i", stub, 2)[0]
            check(slots[slot][:2] == (7, sym), "host JUMP_SLOT")
        elif "12handle_error" in sym:
            check(slots[dest] == (8, None, function(elf, sym)[1]), "host RELATIVE")
        else:
            check(slots[dest][:2] == (6, sym), ("host GLOB_DAT", sym))
        print("host +%d -> %#x %s addend %d" % (off, dest, sym, r["addend"]))


def packet_layout(body, fields):
    """Undo only the observed 16-byte host layout shift. Never consult target bytes."""
    check([f["offset"] for f in fields] == [40, 63, 86, 118, 149, 171, 179], "host offsets")
    shift = fields[2]["addend"] - 39164  # section-relative clone addend in records.json
    check(shift in (0, 16), "unexpected host layout")
    if shift:
        out = bytearray(body)
        for off in (40, 63, 118, 149, 171, 179):
            disp = struct.unpack_from("<i", body, off)[0]
            struct.pack_into("<i", out, off, disp + shift)
        body = bytes(out)
        fields = [dict(f) for f in fields]
        fields[2]["addend"] -= shift
    check(sha(body) == "ca454c001b55f8ade6cc07382a4b41ddff7dbc99a9596912b656e4b8aae3589e",
          "archived harness body")
    return body, fields


def main():
    target = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(sha(target.data) == SHA, "node 115 SHA-256")
    ends = {f["start"]: f["end"] for f in eh_frame_records(target.data)[1]}
    target.fde_starts = set(ends)
    actual = target.read(TARGET, ends[TARGET] - TARGET)
    slots = target.dynamic_slots()
    for site in CALLERS:
        insn = target.read(site, 5)
        check(insn[0] == 0xE8 and site + 5 + struct.unpack("<i", insn[1:])[0] == TARGET, "caller %x" % site)
    data = build()
    again = build()
    elf, elf2 = Elf(data), Elf(again)
    name, va, size = function(elf, SYMBOL)
    body = elf.read(va, size)
    n2, va2, s2 = function(elf2, SYMBOL)
    check(elf2.read(va2, s2) == body, "two cargo builds differ in the function body")
    check(len(body) == len(actual), (len(body), len(actual)))
    rel = relocs(elf, va, size)
    check(name == n2 and rel == relocs(elf2, va2, s2), "two builds differ in symbol or relocations")
    print("host pair %#x .text %#x body %s" % (va, elf.s[".text"]["address"], sha(body)))
    print("host raw bytes", body.hex())
    check_host_link(elf, va, body, rel)
    linked = bytearray(body)
    notes = []
    for r in rel:
        dest, note = destination(target, slots, actual, r)
        struct.pack_into("<i", linked, r["offset"], dest - (TARGET + r["offset"] + 4))
        notes.append("+%d %s type %d: %s" % (r["offset"], r["symbol"][:40], r["type"], note))
        print(notes[-1])
    fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in rel]
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and bytes(linked) == actual, result)
    masked = {o for r in fields for o in range(r["offset"], r["offset"] + 4)}
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        check(compare(bytes(bad), actual, fields)["relocation_qualified"] == (i in masked), ("mutation", i))
    print("%x %d B raw %d/%d, non-reloc %d/%d, linked equal, %d mutation controls, caller %s" % (
        TARGET, len(actual), result["raw_equal_bytes"], result["bytes"], result["equal_non_relocation_bytes"],
        result["non_relocation_bytes"], len(body), ",".join(hex(c) for c in CALLERS)))
    # Preserve both the live raw comparison above and the original packet byte-for-byte.
    body, fields = packet_layout(body, fields)
    check(compare(body, actual, fields) == result, "archived and live comparisons differ")
    harness = {str(p.relative_to(HERE)): sha(p.read_bytes())
               for p in sorted((HERE / "harness").rglob("*")) if p.is_file()}
    record = dict(name="derived Clone for {String, 0xb0-byte field} (%x)" % TARGET, start=TARGET,
                  end=TARGET + len(actual), source_symbol=name, source_offset=0, source_body_sha256=sha(body),
                  target_body_sha256=sha(actual), prediction_sha256=sha(bytes(linked)),
                  direct_callers=[hex(c) for c in CALLERS], destinations=notes, comparison=result,
                  relocations=fields)
    doc = dict(target_sha256=SHA, build=BUILD,
               profile="release, lto=thin, codegen-units=1, opt-level 3, overflow-checks; jemalloc ABI stub as shared object",
               harness_sha256=harness, records=[record])
    outputs = {"records.json": (json.dumps(doc, indent=2) + "\n").encode(), "bodies.bin": body}
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS 1 window, %d B, two builds, %d relocation destinations identified or bound, mutation controls" % (len(body), len(rel)))


if __name__ == "__main__":
    main()
