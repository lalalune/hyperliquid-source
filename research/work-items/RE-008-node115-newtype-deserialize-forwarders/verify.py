#!/usr/bin/env python3
"""Static #115 comparison of seven serde newtype Deserialize forwarders. Only rustc runs; the captured ELF is read, never run."""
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
CALLEE = 0x47a1da0
CALLEE_TOKENS = ("rmp_serde", "deserialize_newtype_struct")
CASES = [  # (type name, target VA, attributed component)
    ("Nonce", 0x4d6dbd0, "consensus"),
    ("Round", 0x535ea20, "serialization"),
    ("BridgeEpoch", 0x535eb60, "serialization"),
    ("FpDecimal", 0x537f6e0, "serialization"),
    ("Decibps", 0x53d4a10, "serialization"),
    ("Oid", 0x5913df0, "serialization"),
    ("TwapId", 0x5a0f570, "serialization"),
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
        return [(off, info & 0xffffffff, add, self.syms[info >> 32])
                for off, info, add in struct.iter_unpack("<QQq", self.body(ri))]


class Target:
    def __init__(self):
        self.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(sha(self.image) == SHA, "node 115 SHA-256")
        self.s = [s for s in sections(self.image) if s["address"]]
        self.ends = {f["start"]: f["end"] for f in eh_frame_records(self.image)[1]}

    def read(self, va, n, want=None):
        for s in self.s:
            if s["address"] <= va and va + n <= s["address"] + s["size"] and s["name"] != ".bss":
                check(want is None or s["name"] == want, (hex(va), s["name"]))
                p = s["offset"] + va - s["address"]
                return self.image[p:p + n], s["name"]
        raise ValueError(hex(va))

    def body(self, va):
        return self.read(va, self.ends[va] - va, ".text")[0]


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
    label = registered_label(CALLEE)
    check(label is not None and all(t in label for t in CALLEE_TOKENS), "callee identity")
    print("jmp destination %x registered as %s" % (CALLEE, label[:100]))
    records, bodies = [], b""
    for tname, va, component in CASES:
        token = "%d%s11deserialize" % (len(tname), tname)
        symbol, index = obj.function(token)
        body = obj.body(index)
        actual = target.body(va)
        check(len(body) == len(actual) == 17, (tname, len(body), len(actual)))
        rel = sorted(obj.relocs(index))
        check(len(rel) == 2, (tname, rel))
        (o1, t1, a1, s1), (o2, t2, a2, s2) = rel
        check((o1, t1, a1) == (3, 2, a1) and s1[1] == 3, (tname, "string field", rel[0]))
        check((o2, t2, a2) == (13, 4, -4) and "deserialize_newtype_struct" in s2[0], (tname, "callee field", rel[1]))
        roff = a1 + 4
        check(obj.body(s1[2])[roff:roff + len(tname)] == tname.encode(), (tname, "object literal"))
        check(body[7:12] == bytes([0xB9]) + struct.pack("<I", len(tname)), (tname, "length immediate"))
        string_va = va + 7 + struct.unpack_from("<i", actual, 3)[0]
        text, sec = target.read(string_va, len(tname))
        check(text == tname.encode() and sec == ".rodata", (tname, hex(string_va), text, sec))
        linked = bytearray(body)
        struct.pack_into("<i", linked, 3, string_va - (va + 7))
        struct.pack_into("<i", linked, 13, CALLEE - (va + 17))
        relocations = [dict(offset=3, type=2, width=4, addend=a1), dict(offset=13, type=4, width=4, addend=-4)]
        result = compare(body, actual, relocations)
        check(result["relocation_qualified"] and bytes(linked) == actual, (tname, result))
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            masked = 3 <= i < 7 or 13 <= i < 17
            check(compare(bytes(bad), actual, relocations)["relocation_qualified"] == masked, (tname, "mutation", i))
        records.append(dict(name="<%s as serde::Deserialize>::deserialize forwarder (%x)" % (tname, va), start=va,
                            end=va + len(actual), component=component, source_symbol=symbol,
                            source_offset=len(bodies), source_body_sha256=sha(body), target_body_sha256=sha(actual),
                            prediction_sha256=sha(bytes(linked)), name_literal_va=hex(string_va),
                            callee=hex(CALLEE), comparison=result, relocations=relocations))
        bodies += body
        print("%x %-11s raw %d/%d, non-reloc %d/%d, literal %x '%s' in .rodata, jmp %x, linked equal, 17 mutation controls" % (
            va, tname, result["raw_equal_bytes"], result["bytes"], result["equal_non_relocation_bytes"],
            result["non_relocation_bytes"], string_va, tname, CALLEE))
    doc = dict(target_sha256=SHA, build=BUILD, source_sha256=sha((HERE / "probe.rs").read_bytes()),
               object_sha256=sha(data), records=records)
    outputs = {"records.json": (json.dumps(doc, indent=2) + "\n").encode(), "bodies.bin": bodies}
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS %d windows, %d bytes, two builds, callee identity, literal identity, per-byte mutation controls" % (
        len(records), len(bodies)))


if __name__ == "__main__":
    main()
