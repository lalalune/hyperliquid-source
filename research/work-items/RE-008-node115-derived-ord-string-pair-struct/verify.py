#!/usr/bin/env python3
"""Static #115 comparison of a derived Ord::cmp for {String, u8, String, u32, fieldless enum} at 0x5828f80.
Only rustc runs; the captured ELF is read, never executed. The harness object is never linked or run."""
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
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = ["rustc", "+1.95.0", "--edition", "2021", "--crate-type", "lib", "--emit", "obj",
         "-C", "opt-level=3", "-C", "overflow-checks=on", "-C", "codegen-units=1"]
TARGET = 0x5828f80
TAILJMP = 0x57d5bc9  # jmp from a larger (enum) Ord::cmp, arguments swapped, +8 into each operand
GOT_MEMCMP = 0x64dfb50


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sh(*a):
    return subprocess.check_output(list(a), text=True)


class Elf:
    def __init__(self, data):
        self.data = data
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

    def glob_dat(self, slot):
        dynsym, dynstr = self.sec(".dynsym"), self.sec(".dynstr")
        for va, info, _ in struct.iter_unpack("<QQq", self.sec(".rela.dyn")):
            if va == slot and info & 0xffffffff == 6:
                off = struct.unpack_from("<I", dynsym, (info >> 32) * 24)[0]
                return dynstr[off:dynstr.index(0, off)].decode()
        return None


def build(tmp):
    obj = tmp / "ord.o"
    subprocess.run(RUSTC + [str(HERE / "harness/ord.rs"), "-o", str(obj)], check=True)
    sec = ".text.cmp_s"
    subprocess.run(["objcopy", "-O", "binary", "--only-section=" + sec, str(obj), str(tmp / "b.bin")], check=True)
    body = (tmp / "b.bin").read_bytes()
    rel, cur = [], None
    for line in sh("readelf", "-rW", str(obj)).splitlines():
        if line.startswith("Relocation section"):
            cur = line.split(chr(39))[1]
        elif cur == ".rela" + sec and re.match(r"^[0-9a-f]{16} ", line):
            p = line.split()
            check(p[2] == "R_X86_64_GOTPCREL" and p[4] == "memcmp", p)
            rel.append(dict(offset=int(p[0], 16), type=9, width=4, addend=-int(p[-1], 16) if p[-2] == "-" else int(p[-1], 16)))
    return body, rel


def main():
    target = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(sha(target.data) == SHA, "node 115 SHA-256")
    ends = {f["start"]: f["end"] for f in eh_frame_records(target.data)[1]}
    print("rustc:", sh("rustc", "+1.95.0", "--version").strip())
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        body, rel = build(Path(a))
        body2, _ = build(Path(b))
    check(body == body2, "two builds differ")
    check(ends.get(TARGET) == TARGET + len(body), ("FDE extent", hex(TARGET), len(body)))
    actual = target.read(TARGET, len(body))
    j = target.read(TAILJMP, 5)
    check(j[0] == 0xE9 and TAILJMP + 5 + struct.unpack("<i", j[1:])[0] == TARGET, "tail jump %x" % TAILJMP)
    linked = bytearray(body)
    notes = []
    for r in rel:
        dest = TARGET + r["offset"] + 4 + struct.unpack_from("<i", actual, r["offset"])[0]
        name = target.glob_dat(dest)
        check(dest == GOT_MEMCMP and name == "memcmp", (hex(dest), name))
        struct.pack_into("<i", linked, r["offset"], dest - (TARGET + r["offset"] + 4))
        notes.append("+0x%x memcmp: GOT %x GLOB_DAT %s" % (r["offset"], dest, name))
        print(notes[-1])
    result = compare(body, actual, rel)
    check(result["relocation_qualified"] and bytes(linked) == actual, result)
    masked = {o for r in rel for o in range(r["offset"], r["offset"] + 4)}
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        check(compare(bytes(bad), actual, rel)["relocation_qualified"] == (i in masked), ("mutation", i))
    print("%x %d B raw %d/%d, non-reloc %d/%d, linked equal, %d mutation controls, tail jump %x" % (
        TARGET, len(actual), result["raw_equal_bytes"], result["bytes"], result["equal_non_relocation_bytes"],
        result["non_relocation_bytes"], len(body), TAILJMP))
    record = dict(name="derived Ord::cmp for {String, u8, String, u32, fieldless enum} (%x)" % TARGET, start=TARGET,
                  end=TARGET + len(actual), source_symbol="cmp_s", source_offset=0, source_body_sha256=sha(body),
                  target_body_sha256=sha(actual), prediction_sha256=sha(bytes(linked)), tail_callers=[hex(TAILJMP)],
                  destinations=notes, comparison=result, relocations=rel)
    doc = dict(target_sha256=SHA, build=RUSTC, harness_sha256={"harness/ord.rs": sha((HERE / "harness/ord.rs").read_bytes())},
               records=[record])
    outputs = {"records.json": (json.dumps(doc, indent=2) + chr(10)).encode(), "bodies.bin": body}
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS 1 window, %d B, two builds, %d relocation destinations identified, mutation controls" % (len(body), len(rel)))


if __name__ == "__main__":
    main()
