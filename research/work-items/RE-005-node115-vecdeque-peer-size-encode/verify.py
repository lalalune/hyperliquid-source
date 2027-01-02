#!/usr/bin/env python3
"""Static #115 comparison of the bincode-fork VecDeque encode instance 0x5826f50 (SizeWriter, 24-byte peer elements).

Adapted from RE-008-node115-vecdeque-entry-size-encode/verify.py. The fork source is rebuilt from the published
bincode 2.0.1 crate (cargo registry, checksum pinned by harness/fetch/Cargo.lock) plus the four PATCHES below
(RE-008's three and one more). Only cargo/rustc run; the captured ELF is read, never executed, and the harness
library is never loaded.

  verify.py            two builds, compare with #115, check committed records.json and bodies.bin
  verify.py --write    the same, then write records.json and bodies.bin
  verify.py --controls rebuild the listed control configurations and report the 448 B candidates"""
import hashlib
import json
import os
from pathlib import Path
import re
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
TOOLCHAIN = "+1.95.0"
BUILD = ["cargo", TOOLCHAIN, "build", "--release", "--offline", "--locked", "-q"]
SYMBOL = "VecDeque$LT$T$GT$$GT$6encode"
LOCATION = 0x64b0ef0
LOCATIONS = (0x64b0ef0, 0x64a1e28)
ZERO_U32 = 0x459e6c
TARGETS = [
    dict(va=0x5826f50, size=448, varint=0x5822b90, u32=0x58220e0, callers=[0x5aaad87],
         name="<VecDeque<(NodeIp, PeerInfo)> as Encode>::encode, SizeWriter"),
]
PATCHES = [
    ("src/enc/encoder.rs",
     "pub struct EncoderImpl<W: Writer, C: Config> XOPEN\n    writer: W,\n    config: C,\nXCLOSE",
     "pub struct EncoderImpl<W: Writer, C: Config> XOPEN\n    prefix: Option<usize>,\n    writer: W,\n    config: C,\nXCLOSE",
     "16 bytes precede the writer (#115 uses enc+0x10); never read here; Option<usize> is a layout stand-in"),
    ("src/enc/encoder.rs", "EncoderImpl XOPEN writer, config XCLOSE", "EncoderImpl XOPEN prefix: None, writer, config XCLOSE",
     "constructor for the stand-in field"),
    ("src/varint/encode_unsigned.rs", "pub fn varint_encode_u64<W: Writer>(",
     "XHASH[inline]\npub fn varint_encode_u64<W: Writer>(",
     "#115 calls per-CGU varint copies without the endian argument (0x5822b90, 0x5822910); an inline hint gives local copies"),
    ("src/enc/impls.rs", "impl Encode for u32 XOPEN\n    fn encode", "impl Encode for u32 XOPEN\n    XHASH[inline(never)]\n    fn encode",
     "#115 keeps <u32 as Encode>::encode out of line (0x58220e0, called from this window and many others); inferred, not observed source"),
]


def fill(s):
    s = re.sub(r"\bXOPEN\b", chr(123), s)
    s = re.sub(r"\bXCLOSE\b", chr(125), s)
    return re.sub(r"\bXHASH\b", chr(35), s)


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

    def dynamic_slots(self):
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

    def location(self, va):
        """(file, line, column) of a core::panic::Location whose pointer is a RELATIVE dynamic relocation."""
        kind, _, add = self.dynamic_slots()[va]
        check(kind == 8, ("Location pointer", hex(va)))
        _, n, line, col = struct.unpack("<QQII", self.read(va, 24))
        return self.read(add, n).decode(), line, col


def bincode_source():
    meta = subprocess.run(["cargo", TOOLCHAIN, "metadata", "--format-version", "1", "--locked",
                           "--manifest-path", str(HERE / "harness/fetch/Cargo.toml")],
                          check=True, capture_output=True, text=True).stdout
    pk = [p for p in json.loads(meta)["packages"] if p["name"] == "bincode"]
    check(len(pk) == 1 and pk[0]["version"] == "2.0.1", pk)
    return Path(pk[0]["manifest_path"]).parent


def make_fork(dst, skip=()):
    shutil.copytree(bincode_source(), dst)
    toml = (dst / "Cargo.toml").read_text()
    parts = re.split(r"(?m)^(?=\[)", toml)
    drop = ("[dev-dependencies", "[[bench", "[[test", "[[example")
    (dst / "Cargo.toml").write_text("".join(p for p in parts if not p.startswith(drop)))
    for i, (rel, old, new, _why) in enumerate(PATCHES):
        if i in skip:
            continue
        f = dst / rel
        text = f.read_text()
        check(text.count(fill(old)) == 1, ("patch anchor", rel, old[:40]))
        f.write_text(text.replace(fill(old), fill(new)))
    names = sorted(set([p[0] for p in PATCHES] + ["Cargo.toml"]))
    return dict((rel, sha((dst / rel).read_bytes())) for rel in names)


def build(skip=(), units=None):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        ws = Path(tmp) / "harness"
        shutil.copytree(HERE / "harness", ws, ignore=shutil.ignore_patterns("fetch"))
        patched = make_fork(ws / "z_forks" / "bincode-fork", skip)
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "target"))
        env.pop("RUSTFLAGS", None)
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        if units:
            env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = str(units)
        subprocess.run(BUILD, cwd=ws, env=env, check=True)
        return (Path(tmp) / "target/release/libvdq.so").read_bytes(), patched


def relocs(elf, va, n):
    symtab = elf.symbols()
    out = []
    for off, info, add in struct.iter_unpack("<QQq", elf.sec(".rela.text")):
        if va <= off < va + n:
            name, kind, value, _ = symtab[info >> 32]
            if kind == 3:
                dest = value + add + 4
                hit = [f for f, k, v, z in symtab if k == 2 and v == dest and z]
                check(len(hit) == 1, ("section-relative field", hex(dest), hit))
                name, value, add = hit[0], dest, -4
            out.append(dict(offset=off - va, type=info & 0xffffffff, width=4, addend=add, symbol=name, value=value))
    return sorted(out, key=lambda r: r["offset"])


def candidate(elf, t):
    """The VecDeque encode instance of the FDE length; exactly one must exist."""
    hits = [(n, v, z) for n, k, v, z in elf.symbols() if k == 2 and SYMBOL in n and z == t["size"]]
    check(len(hits) == 1, hits)
    return hits[0]


def registered(start):
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    rows = list(reg.get("windows", []))
    for shard in reg["shards"]:
        rows += json.loads((ROOT / shard).read_text())["windows"]
    return [w for w in rows if w["start"] == start and w.get("target", "node115") == "node115"]


def destination(target, slots, actual, elf, r, t):
    p = t["va"] + r["offset"]
    dest = p + 4 + struct.unpack_from("<i", actual, r["offset"])[0]
    sym = r["symbol"]
    if r["type"] == 9:
        kind, name, add = slots[dest]
        check(kind == 8 and "panic_const_add_overflow" in sym, (sym, hex(dest), kind))
        rows = registered(add)
        check(len(rows) == 1, rows)
        return dest, ("GOT %x RELATIVE -> %x, registered %s (label ends %s); the build calls "
                      "panic_const_add_overflow; which name the #115 helper carries is not established"
                      % (dest, add, rows[0]["id"], rows[0]["label"][-30:]))
    if r["type"] == 2 and dest in LOCATIONS:
        ours = elf.location(r["value"] + r["addend"] + 4)
        theirs = target.location(dest)
        check(ours == theirs, (ours, theirs))
        return dest, "Location %x = %s:%d:%d (equal in build and #115)" % ((dest,) + theirs)
    if r["type"] == 2:
        ours = elf.read(r["value"] + r["addend"] + 4, 4)
        check(dest == ZERO_U32 and ours == target.read(dest, 4) == bytes(4), (hex(dest), ours))
        return dest, "rodata %x: 4 zero bytes, the u32 variant index 0 (equal in build and #115)" % dest
    check(r["type"] == 4 and dest in target.fde_starts, (sym, hex(dest)))
    rows = registered(dest)
    if "varint_encode_u64" in sym:
        check(dest == t["varint"] and len(rows) == 1, (hex(dest), rows))
        return dest, "call %x varint_encode_u64 (already registered as %s)" % (dest, rows[0]["id"])
    check(dest == t["u32"] and "u32" in sym and len(rows) == 1, (sym, hex(dest), rows))
    return dest, "call %x <u32 as Encode>::encode (already registered as %s)" % (dest, rows[0]["id"])


def target_elf():
    target = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(sha(target.data) == SHA, "node 115 SHA-256")
    ends = dict((f["start"], f["end"]) for f in eh_frame_records(target.data)[1])
    target.fde_starts = set(ends)
    for t in TARGETS:
        check(ends[t["va"]] - t["va"] == t["size"], ("FDE extent", hex(t["va"])))
    return target


def controls():
    target = target_elf()
    cases = [("all patches, codegen-units=16", (), None), ("without u32 inline(never)", (3,), None),
             ("all patches, codegen-units=3", (), 3), ("all patches, codegen-units=8", (), 8)]
    for label, skip, units in cases:
        elf = Elf(build(skip, units)[0])
        for t in TARGETS:
            actual = target.read(t["va"], t["size"])
            rows = []
            for n, k, v, s in elf.symbols():
                if k == 2 and SYMBOL in n:
                    body = elf.read(v, s)
                    fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in relocs(elf, v, s)]
                    ok = len(body) == len(actual) and compare(body, actual, fields)["relocation_qualified"]
                    if s == t["size"] or ok:
                        rows.append("%d B %s" % (s, "relocation-qualified" if ok else "differs"))
            print("control %-34s %x: VecDeque encode instances: %s" % (label, t["va"], "; ".join(rows) or "no 448 B instance"))


def main():
    target = target_elf()
    slots = target.dynamic_slots()
    (data, patched), (again, patched2) = build(), build()
    check(patched == patched2, "patched fork differs between builds")
    elf, elf2 = Elf(data), Elf(again)
    records, bodies, total = [], b"", 0
    for t in TARGETS:
        actual = target.read(t["va"], t["size"])
        for site in t["callers"]:
            insn = target.read(site, 5)
            check(insn[0] == 0xE8 and site + 5 + struct.unpack("<i", insn[1:])[0] == t["va"], "caller %x" % site)
        name, va, size = candidate(elf, t)
        body = elf.read(va, size)
        n2, va2, s2 = candidate(elf2, t)
        check(elf2.read(va2, s2) == body, "two cargo builds differ in the function body")
        check(len(body) == len(actual), (len(body), len(actual)))
        rel = relocs(elf, va, size)
        notes = []
        for r in rel:
            dest, note = destination(target, slots, actual, elf, r, t)
            notes.append("+%d %s type %d: %s" % (r["offset"], r["symbol"][:40], r["type"], note))
            print(notes[-1])
        fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in rel]
        result = compare(body, actual, fields)
        check(result["relocation_qualified"], result)
        masked = set(o for r in fields for o in range(r["offset"], r["offset"] + 4))
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            check(compare(bytes(bad), actual, fields)["relocation_qualified"] == (i in masked), ("mutation", i))
        print("%x %d B raw %d/%d, non-reloc %d/%d, %d mutation controls, caller %s" % (
            t["va"], len(actual), result["raw_equal_bytes"], result["bytes"], result["equal_non_relocation_bytes"],
            result["non_relocation_bytes"], len(body), ",".join(hex(c) for c in t["callers"])))
        records.append(dict(name="bincode-fork %s (%x)" % (t["name"], t["va"]), start=t["va"], end=t["va"] + len(actual),
                            source_symbol=name, source_offset=len(bodies), source_length=len(body),
                            source_body_sha256=sha(body), target_body_sha256=sha(actual),
                            direct_callers=[hex(c) for c in t["callers"]], destinations=notes,
                            comparison=result, relocations=fields))
        bodies += body
        total += len(body)
    harness = dict((str(p.relative_to(HERE)), sha(p.read_bytes()))
                   for p in sorted((HERE / "harness").rglob("*")) if p.is_file())
    doc = dict(target_sha256=SHA, build=BUILD,
               profile="release, lto=thin, codegen-units=16, opt-level 3, overflow-checks; cdylib",
               upstream="bincode 2.0.1 (crates.io, checksum in harness/fetch/Cargo.lock) + PATCHES in verify.py",
               patches=[dict(file=p[0], why=p[3]) for p in PATCHES],
               patched_sha256=patched, harness_sha256=harness, records=records)
    outputs = dict([("records.json", (json.dumps(doc, indent=2) + "\n").encode()), ("bodies.bin", bodies)])
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS %d windows, %d B, two builds, mutation controls" % (len(records), total))


if __name__ == "__main__":
    controls() if sys.argv[1:] == ["--controls"] else main()
