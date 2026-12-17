#!/usr/bin/env python3
# Static node 115 comparison of the <&ConsensusStage as Debug>::fmt forwarder (placeholder type name).
# Only cargo/rustc run; the captured ELF is read, never executed.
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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"]
NAMES = [b"CertifiedTwoChain", b"CommitTx", b"CommitBlock", b"VoteTx", b"VoteBlock", b"Propose"]
FORWARDER = "_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt"
TARGETS = [0x2d48550]
CALLS = [0x25f8e27, 0x25f8e94, 0x25f8f54, 0x25f8f9f]  # direct calls from list/set Debug 0x25f8d80
LEN_LEA, PTR_LEA = 9, 20  # offsets of the two lea instructions


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    def __init__(self, data):
        self.data = data
        check(data[:6] == b"\x7fELF\x02\x01", "ELF64")
        shoff, = struct.unpack_from("<Q", data, 0x28)
        es, n, si = struct.unpack_from("<3H", data, 0x3a)
        self.h = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * es) for i in range(n)]
        names = self.h[si][4]
        self.sec = {}
        for h in self.h:
            self.sec[data[names + h[0]:data.index(0, names + h[0])].decode()] = h
        r = self.sec[".rela.dyn"]
        self.relative = {va: d for va, info, d in struct.iter_unpack("<QQq", data[r[4]:r[4] + r[5]]) if info == 8}

    def read(self, va, n):
        for h in self.h:
            if h[1] != 8 and h[3] and h[3] <= va and va + n <= h[3] + h[5]:
                return self.data[h[4] + va - h[3]:h[4] + va - h[3] + n]
        raise ValueError(hex(va))

    def symbols(self):
        s = self.sec[".symtab"]
        strtab = self.h[s[6]][4]
        for off in range(s[4], s[4] + s[5], s[9]):
            name, info, _, _, val, size = struct.unpack_from("<IBBHQQ", self.data, off)
            if info & 15 == 2:
                yield self.data[strtab + name:self.data.index(0, strtab + name)].decode(), val, size


def lea(body, va, at):
    check(body[at:at + 3] == b"\x48\x8d\x0d", "lea rcx,[rip+d] at +%d" % at)
    return va + at + 7 + struct.unpack_from("<i", body, at + 3)[0]


def tables(elf, body, va):
    # Return (length table VA, pointer table VA) after checking they hold the four names.
    lens, ptrs = lea(body, va, LEN_LEA), lea(body, va, PTR_LEA)
    for i, name in enumerate(NAMES):
        n, = struct.unpack("<Q", elf.read(lens + 8 * i, 8))
        p = elf.relative.get(ptrs + 8 * i)
        check(n == len(name) and p is not None and elf.read(p, n) == name, ("name table", hex(va), i))
    return lens, ptrs


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        ws = Path(tmp) / "harness"
        shutil.copytree(HERE / "harness", ws)
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "target"))
        subprocess.run(BUILD, cwd=ws, env=env, check=True)
        out = Path(tmp) / "target/release"
        return (out / "two").read_bytes(), (out / "one").read_bytes()


def main():
    target = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(sha(target.data) == SHA, "node 115 SHA-256")
    two, one = build()
    check((two, one) == build(), "two cargo builds differ")
    elf = Elf(two)
    found = []
    for name, va, size in elf.symbols():
        if FORWARDER in name and size > PTR_LEA + 7:
            body = elf.read(va, size)
            try:
                tables(elf, body, va)
            except (ValueError, KeyError, struct.error):
                continue
            found.append((name, va, body))
    check(len(found) == 1, ("forwarders", len(found)))
    name, va, body = found[0]
    print("two: %s at %x, %d B, absolute pointer table, name tables verified" % (name, va, len(body)))
    neg = Elf(one)
    negs = [neg.read(v, s) for n, v, s in neg.symbols() if FORWARDER in n and s > 6 and neg.read(v, 6) == body[:6]]
    check(len(negs) == 1, "single-user control forwarder")
    nb = negs[0]
    check(b"\x48\x63\x04\x81" in nb and nb != body, "control keeps a relative table")
    for site in CALLS:
        insn = target.read(site, 5)
        check(insn[0] == 0xE8 and site + 5 + struct.unpack("<i", insn[1:])[0] == TARGETS[0], "call %x" % site)
    print("direct calls to %x from %s" % (TARGETS[0], ", ".join(hex(c) for c in CALLS)))
    relocations = [dict(offset=LEN_LEA + 3, type=2, width=4, addend=-4),
                   dict(offset=PTR_LEA + 3, type=2, width=4, addend=-4)]
    masked = {o for r in relocations for o in range(r["offset"], r["offset"] + 4)}
    records = []
    for tva in TARGETS:
        actual = target.read(tva, len(body))
        lens, ptrs = tables(target, actual, tva)
        check(target.read(tva + len(body), 1) == b"\xcc", "FDE end padding")
        linked = bytearray(body)
        for r, dest in zip(relocations, (lens, ptrs)):
            struct.pack_into("<i", linked, r["offset"], dest + r["addend"] - (tva + r["offset"]))
        result = compare(body, actual, relocations)
        control = compare(nb, actual, relocations) if len(nb) == len(actual) else None
        check(control is None or not control["relocation_qualified"], "negative control must not qualify")
        print("one (single table user, negative control) vs %x: %d B, movsxd relative table, non-reloc %s" % (
            tva, len(nb), "n/a" if control is None else "%d/%d" % (control["equal_non_relocation_bytes"], control["non_relocation_bytes"])))
        check(result["relocation_qualified"] and bytes(linked) == actual, (hex(tva), result))
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            check(compare(bytes(bad), actual, relocations)["relocation_qualified"] == (i in masked), ("mutation", i))
        records.append(dict(name="<&ConsensusStage as Debug>::fmt (%x)" % tva, start=tva, end=tva + len(actual),
                            source_symbol=name, source_offset=0, source_body_sha256=sha(body),
                            target_body_sha256=sha(actual), prediction_sha256=sha(bytes(linked)),
                            length_table=hex(lens), pointer_table=hex(ptrs), comparison=result,
                            relocations=relocations))
        print("%x %d B raw %d/%d, non-reloc %d/%d, linked equal, tables %x/%x hold the 6 names, %d mutation controls" % (
            tva, len(actual), result["raw_equal_bytes"], result["bytes"], result["equal_non_relocation_bytes"],
            result["non_relocation_bytes"], lens, ptrs, len(body)))
    harness = {str(p.relative_to(HERE)): sha(p.read_bytes())
               for p in sorted((HERE / "harness").rglob("*")) if p.is_file()}
    doc = dict(target_sha256=SHA, build=BUILD, profile="release, lto=thin, opt-level 3, overflow-checks, default CGUs",
               harness_sha256=harness, negative_control=dict(bin="one", bytes=len(nb), body_sha256=sha(nb)),
               records=records)
    outputs = {"records.json": (json.dumps(doc, indent=2) + "\n").encode(), "bodies.bin": body}
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS %d window(s)," % len(TARGETS) + " %d B each, two builds, name tables, direct callers, negative control, mutation controls" % len(body))


if __name__ == "__main__":
    main()
