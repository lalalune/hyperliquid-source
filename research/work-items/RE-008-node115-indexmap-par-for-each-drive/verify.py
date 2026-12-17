#!/usr/bin/env python3
"""Static #115 comparison of the twin rayon Map::drive_unindexed bodies 0x5b5bc90 and 0x5b5bde0.
Only cargo/rustc run; the captured ELF is read, never executed. The harness is a staticlib and is never run."""
import glob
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
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"]
LIB = "libnode115_indexmap_for_each.a"
PAT = ("rayon..iter..map..Map", "rayon..iter..ParallelIterator", "15drive_unindexed")
TLS = 0x5bbd780  # registered FnOnce::call_once (thread-local worker lookup)
# target start -> (direct caller, in_worker/join destination, closure-shim destination)
TARGETS = {0x5b5bc90: (0x58e89f9, 0x59ef3e0, 0x5943160), 0x5b5bde0: (0x58e7549, 0x59ef5f0, 0x5943850)}
RTYPE = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sh(*a, **k):
    return subprocess.check_output(list(a), text=True, **k)


class Elf:
    def __init__(self, data):
        self.data = data
        check(data[:6] == b"ELF", "ELF64 LE")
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

    def relative(self):
        out = {}
        for va, info, add in struct.iter_unpack("<QQq", self.sec(".rela.dyn")):
            if info & 0xffffffff == 8:
                out[va] = add
        return out


def registered(start):
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    for shard in reg["shards"]:
        for w in json.loads((ROOT / shard).read_text())["windows"]:
            if w["start"] == start and w.get("target", "node115") == "node115":
                return w["label"]
    return None


def relocs(obj, sec):
    rel, cur = [], None
    for line in sh("readelf", "-rW", obj).splitlines():
        if line.startswith("Relocation section"):
            cur = line.split(chr(39))[1]
        elif cur == ".rela" + sec and re.match(r"^[0-9a-f]{16} ", line):
            p = line.split()
            rel.append(dict(offset=int(p[0], 16), type=RTYPE[p[2]], width=4,
                            addend=int(p[-1], 16) if p[-2] == "+" else -int(p[-1], 16), symbol=p[4]))
    return rel


def build(tmp):
    ws = tmp / "harness"
    shutil.copytree(HERE / "harness", ws)
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "target"))
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    subprocess.run(BUILD, cwd=ws, env=env, check=True)
    (tmp / "o").mkdir()
    subprocess.run(["ar", "x", str(tmp / "target/release" / LIB)], cwd=tmp / "o", check=True)
    hits = []
    for o in sorted(glob.glob(str(tmp / "o/*.o"))):
        for line in sh("nm", "-S", "--defined-only", o).splitlines():
            p = line.split()
            if len(p) == 4 and p[2] in "tT" and all(t in p[3] for t in PAT):
                hits.append((o, int(p[1], 16), p[3]))
    check(len(hits) == 1, ("candidate instances", [(h[1], h[2][:60]) for h in hits]))
    o, size, sym = hits[0]
    sec = ".text." + sym
    subprocess.run(["objcopy", "-O", "binary", "--only-section=" + sec, o, str(tmp / "body.bin")], check=True)
    body = (tmp / "body.bin").read_bytes()
    check(len(body) == size, (len(body), size))
    return sym, body, relocs(o, sec)


def destination(target, rel, start, actual, r, expect):
    caller, join, shim = expect
    dest = start + r["offset"] + 4 + struct.unpack_from("<i", actual, r["offset"])[0]
    s = r["symbol"]
    if r["type"] == 9:
        check("global_registry" in s and dest in rel, (s, hex(dest)))
        label = registered(rel[dest])
        check(label and "global_registry" in label, (s, hex(rel[dest]), label))
        return dest, "GOT %x RELATIVE -> %x, registered: %s" % (dest, rel[dest], label[:90])
    check(r["type"] == 4 and dest in target.fde_starts, (s, hex(dest)))
    if "FnOnce9call_once" in s:
        label = registered(dest)
        check(dest == TLS and label and "call_once" in label, (s, hex(dest), label))
        return dest, "call %x, registered: %s" % (dest, label)
    if "in_worker" in s:
        label = registered(dest)
        check(dest == join and label, (s, hex(dest), label))
        return dest, "call %x (complete FDE, registered as %s; candidate symbol rayon_core::registry::in_worker)" % (dest, label)
    check("FnMut" in s and dest == shim, (s, hex(dest)))
    return dest, "call %x (complete FDE, unregistered; candidate symbol <&F as FnMut>::call_mut, user closure not identified)" % dest


def main():
    target = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(sha(target.data) == SHA, "node 115 SHA-256")
    ends = {f["start"]: f["end"] for f in eh_frame_records(target.data)[1]}
    target.fde_starts = set(ends)
    rel = target.relative()
    print("rustc:", sh("rustc", "+1.95.0", "--version").strip())
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as a, tempfile.TemporaryDirectory(dir=ROOT / "work") as b:
        sym, body, rels = build(Path(a))
        sym2, body2, _ = build(Path(b))
    check(body == body2, "two cargo builds differ in the function body")
    print("candidate %s %d B, %d relocations, two builds equal" % (sym[:100], len(body), len(rels)))
    fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in rels]
    masked = {o for r in fields for o in range(r["offset"], r["offset"] + 4)}
    records = []
    for start, expect in sorted(TARGETS.items()):
        check(ends.get(start) == start + len(body), ("FDE extent", hex(start)))
        actual = target.read(start, len(body))
        insn = target.read(expect[0], 5)
        check(insn[0] == 0xE8 and expect[0] + 5 + struct.unpack("<i", insn[1:])[0] == start, "caller %x" % expect[0])
        linked = bytearray(body)
        notes = []
        for r in rels:
            dest, note = destination(target, rel, start, actual, r, expect)
            struct.pack_into("<i", linked, r["offset"], dest - (start + r["offset"] + 4))
            notes.append("+0x%x %s: %s" % (r["offset"], r["symbol"][:48], note))
        result = compare(body, actual, fields)
        check(result["relocation_qualified"] and bytes(linked) == actual, result)
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            check(compare(bytes(bad), actual, fields)["relocation_qualified"] == (i in masked), ("mutation", i))
        print("%x..%x %d B raw %d/%d, non-reloc %d/%d, linked equal, %d mutation controls, caller %x" % (
            start, start + len(body), len(actual), result["raw_equal_bytes"], result["bytes"],
            result["equal_non_relocation_bytes"], result["non_relocation_bytes"], len(body), expect[0]))
        for n in notes:
            print("  " + n)
        records.append(dict(name="rayon Map::drive_unindexed for an IndexMap par_iter().for_each (%x)" % start, start=start,
                            end=start + len(body), source_symbol=sym, source_offset=0, source_body_sha256=sha(body),
                            target_body_sha256=sha(actual), prediction_sha256=sha(bytes(linked)),
                            direct_callers=[hex(expect[0])], destinations=notes, comparison=result, relocations=fields))
    harness = {str(p.relative_to(HERE)): sha(p.read_bytes()) for p in sorted((HERE / "harness").rglob("*")) if p.is_file()}
    doc = dict(target_sha256=SHA, build=BUILD,
               profile="staticlib, release, lto=thin, codegen-units=7, opt-level 3, overflow-checks; rayon 1.10.0, rayon-core 1.12.1, indexmap 2.10.0",
               harness_sha256=harness, records=records)
    outputs = {"records.json": (json.dumps(doc, indent=2) + chr(10)).encode(), "bodies.bin": body}
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS 2 windows, %d B each, one candidate body, two builds, %d relocation destinations per window identified, mutation controls" % (len(body), len(rels)))


if __name__ == "__main__":
    main()
