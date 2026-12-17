#!/usr/bin/env python3
"""Static #115 comparison of five small helpers. Only rustc runs; the captured ELF is read, never run."""
import hashlib
import json
from pathlib import Path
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
BUILD = ["rustc", "+1.95.0", "--crate-type=rlib", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
         "-Copt-level=3", "-Ccodegen-units=1", "-Crelocation-model=pie", "--emit=obj",
         "--crate-name=probe", "-o", "probe.o", "probe.rs"]
SDALLOCX = "_rjem_sdallocx"
STR_DEBUG = "_RNvXsh_NtCsgEmfK2I1SDS_4core3fmteNtB5_5Debug3fmt"
GOT = {0x64df4a0: (0x635de30, SDALLOCX), 0x64df700: (0x1689750, STR_DEBUG)}
CASES = [  # (name, source token, target VA, GOT slot, direct call sites)
    ("Vec buffer release, 288-byte elements", "11release_288", 0x5967cb0, 0x64df4a0, [0x5b430d2, 0x5b451b1]),
    ("Vec buffer release, 512-byte elements", "11release_512", 0x5967cd0, 0x64df4a0, [0x5b431c1]),
    ("Vec buffer release, 352-byte elements", "11release_352", 0x5967cf0, 0x64df4a0, [0x5b4cd7c]),
    ("Vec buffer release, 328-byte elements", "11release_328", 0x5967d10, 0x64df4a0, [0x5b4ebbc]),
    ("<&String as Debug>::fmt forwarder", "16debug_string_ref", 0x57d1590, 0x64df700, [0x566e632, 0x566e72b]),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Object:
    def __init__(self, data):
        self.data = data
        check(data[:6] == b"\x7fELF\x02\x01", "object format")
        base, = struct.unpack_from("<Q", data, 40)
        step, count, names = struct.unpack_from("<HHH", data, 58)
        self.h = [struct.unpack_from("<IIQQQQIIQQ", data, base + i * step) for i in range(count)]
        self.names = [self.string(names, h[0]) for h in self.h]
        self.idx = {n: i for i, n in enumerate(self.names)}
        sym = self.h[self.idx[".symtab"]]
        self.syms = []
        for off in range(sym[4], sym[4] + sym[5], sym[9]):
            name, typ, _, ndx, val, size = struct.unpack_from("<IBBHQQ", data, off)
            self.syms.append((self.string(sym[6], name), typ & 15, ndx, val, size))

    def string(self, index, off):
        pos = self.h[index][4] + off
        return self.data[pos:self.data.index(0, pos)].decode()

    def body(self, index):
        h = self.h[index]
        return self.data[h[4]:h[4] + h[5]]

    def function(self, token):
        m = [(n, i) for n, k, i, v, size in self.syms
             if k == 2 and token in n and v == 0 and self.names[i] == ".text." + n and self.h[i][5] == size]
        check(len(m) == 1, ("function", token, m))
        return m[0]

    def relocs(self, index):
        ri = self.idx[".rela" + self.names[index]]
        out = []
        for off, info, add in struct.iter_unpack("<QQq", self.body(ri)):
            name = self.syms[info >> 32][0]
            out.append((off, info & 0xffffffff, add, name))
        return out


class Target:
    def __init__(self):
        self.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(sha(self.image) == SHA, "node 115 SHA-256")
        self.s = {s["name"]: s for s in sections(self.image)}
        self.ends = {f["start"]: f["end"] for f in eh_frame_records(self.image)[1]}
        r = self.s[".rela.dyn"]
        self.relative = {va: d for va, info, d in struct.iter_unpack(
            "<QQq", self.image[r["offset"]:r["offset"] + r["size"]]) if info == 8}

    def read(self, va, n):
        t = self.s[".text"]
        check(t["address"] <= va and va + n <= t["address"] + t["size"], hex(va))
        p = t["offset"] + va - t["address"]
        return self.image[p:p + n]

    def body(self, va):
        return self.read(va, self.ends[va] - va)


def registered_label(start):
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    for shard in reg["shards"]:
        for w in json.loads((ROOT / shard).read_text())["windows"]:
            if w["start"] == start:
                return w["label"]
    return None


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        (Path(tmp) / "probe.rs").write_bytes((HERE / "probe.rs").read_bytes())
        subprocess.run(BUILD, cwd=tmp, check=True, capture_output=True)
        return (Path(tmp) / "probe.o").read_bytes()


def main():
    target = Target()
    data = build()
    check(data == build(), "two compiler runs differ")
    obj = Object(data)
    for slot, (dest, symbol) in GOT.items():
        check(target.relative.get(slot) == dest, "GOT slot %x" % slot)
        label = registered_label(dest)
        check(label is not None and symbol in label, "GOT destination identity %x" % dest)
        print("GOT %x -> %x registered as %s" % (slot, dest, label[:90]))
    records, bodies = [], b""
    for name, token, va, slot, calls in CASES:
        symbol, index = obj.function(token)
        body = obj.body(index)
        actual = target.body(va)
        check(len(body) == len(actual), (name, len(body), len(actual)))
        for site in calls:
            insn = target.read(site, 5)
            check(insn[0] == 0xE8 and site + 5 + struct.unpack("<i", insn[1:])[0] == va, "call %x" % site)
        (off, typ, add, sym), = obj.relocs(index)
        check(typ in (9, 41, 42) and add == -4 and sym == GOT[slot][1], (name, typ, sym))
        relocations = [dict(offset=off, type=typ, width=4, addend=add)]
        linked = bytearray(body)
        struct.pack_into("<i", linked, off, slot + add - (va + off))
        result = compare(body, actual, relocations)
        check(result["relocation_qualified"] and bytes(linked) == actual, (name, result))
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            masked = off <= i < off + 4
            check(compare(bytes(bad), actual, relocations)["relocation_qualified"] == masked, (name, "mutation", i))
        records.append(dict(name="%s (%x)" % (name, va), start=va, end=va + len(actual),
                            source_symbol=symbol, source_offset=len(bodies), source_body_sha256=sha(body),
                            target_body_sha256=sha(actual), prediction_sha256=sha(bytes(linked)),
                            direct_callers=[hex(c) for c in calls],
                            got_slot=hex(slot), got_destination=hex(GOT[slot][0]), got_symbol=GOT[slot][1],
                            comparison=result, relocations=relocations))
        bodies += body
        print("%x %3d B raw %d/%d, non-reloc %d/%d, linked equal, %d mutation controls, callers %s" % (
            va, len(body), result["raw_equal_bytes"], result["bytes"], result["equal_non_relocation_bytes"],
            result["non_relocation_bytes"], len(body), ",".join(hex(c) for c in calls)))
    stride = target.read(0x5b430b5, 8)
    check(stride == bytes.fromhex("498d9c2420010000"), "288-byte element stride in caller loop")
    print("caller 0x5b41380 element loop: lea rbx,[r12+0x120] at 0x5b430b5 (stride 288)")
    doc = dict(target_sha256=SHA, build=BUILD, source_sha256=sha((HERE / "probe.rs").read_bytes()),
               object_sha256=sha(data), records=records)
    outputs = {"records.json": (json.dumps(doc, indent=2) + "\n").encode(), "bodies.bin": bodies}
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS 5 windows, %d bytes, two builds, GOT identities, direct callers, per-byte mutation controls" % len(bodies))


if __name__ == "__main__":
    main()
