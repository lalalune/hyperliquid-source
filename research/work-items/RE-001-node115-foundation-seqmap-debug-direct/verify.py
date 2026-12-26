#!/usr/bin/env python3
"""Rebuild a probe crate under the #115 link model and compare complete functions with node #115.

Link model: the probe is one executable crate (opt-level 3, 16 codegen units, overflow checks,
-Clto=thin), never run. Built as an rlib linked into a small executable instead, the calls to the
crate's own generic map functions stay GOT-indirect (6 bytes) where #115 calls them directly.
Every comparison masks only the relocation fields recorded by rustc.
Destinations are decoded from #115, so they are observations of the target, not a link result.

  verify.py           rebuild twice, compare with the committed bytes and #115, run the controls
  verify.py --static  recheck committed bytes, destinations and controls without rustc
  verify.py --write   rebuild, then rewrite bodies.bin and records.json from spec.json
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
FLAGS = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]


class Image:
    def __init__(self):
        self.blob = NODE.read_bytes()
        require(hashlib.sha256(self.blob).hexdigest() == TARGET, "wrong target")
        phoff, shoff = struct.unpack_from("<QQ", self.blob, 32)
        phnum, _, shnum, shstr = struct.unpack_from("<HHHH", self.blob, 56)
        rows = [struct.unpack_from("<IIQQQQQQ", self.blob, phoff + 56 * i) for i in range(phnum)]
        self.segments = [(r[3], r[2], r[5]) for r in rows if r[0] == 1]
        self.relative, self.extents = dict(), dict()
        secs = [struct.unpack_from("<IIQQQQIIQQ", self.blob, shoff + 64 * i) for i in range(shnum)]
        for s in secs:
            if s[1] == 4 and s[9] == 24:
                for at in range(s[4], s[4] + s[5], 24):
                    slot, info, addend = struct.unpack_from("<QQq", self.blob, at)
                    if info == 8:
                        self.relative[slot] = addend
            start = secs[shstr][4] + s[0]
            if self.blob[start:self.blob.index(0, start)] == b".eh_frame":
                self.frames(s[3], s[4], s[5])

    def frames(self, va, off, size):
        at, end = off, off + size
        while at < end:
            length, cie = struct.unpack_from("<II", self.blob, at)
            if length == 0:
                break
            if cie:
                pc, span = struct.unpack_from("<iI", self.blob, at + 8)
                start = va + at - off + 8 + pc
                self.extents[start] = start + span
            at += 4 + length

    def read(self, va, size):
        for start, off, length in self.segments:
            if start <= va and va + size <= start + length:
                return self.blob[off + va - start:off + va - start + size]
        raise ValueError("address outside the image")


def clean(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def functions(obj):
    shoff = struct.unpack_from("<Q", obj, 40)[0]
    size, count, names = struct.unpack_from("<HHH", obj, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * size) for i in range(count)]

    def text(table, at):
        return obj[table + at:obj.index(0, table + at)].decode()

    symtab = next(s for s in secs if s[1] == 2)
    strings = secs[symtab[6]][4]
    symbols = []
    for i in range(symtab[5] // 24):
        name, info, _, shn, value, length = struct.unpack_from("<IBBHQQ", obj, symtab[4] + 24 * i)
        symbols.append((text(strings, name), info, shn, value, length))
    relocs = dict()
    for s in secs:
        if s[1] == 4:
            for k in range(s[5] // 24):
                off, info, addend = struct.unpack_from("<QQq", obj, s[4] + 24 * k)
                y = symbols[info >> 32]
                name = y[0] or (text(secs[names][4], secs[y[2]][0]) if y[2] < count else "?")
                name = name[6:] if name.startswith(".text.") else name
                relocs.setdefault(s[7], []).append((off, info & 0xffffffff, clean(name), addend))
    for name, info, shn, value, length in symbols:
        if info & 15 == 2 and 0 < shn < count and length:
            at = secs[shn][4] + value
            rows = [(o - value, t, n, a) for o, t, n, a in relocs.get(shn, []) if value <= o < value + length]
            yield clean(name), obj[at:at + length], sorted(rows)


def build(source, out):
    common = dict(check=True, capture_output=True, cwd=out)
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-type=bin", "--crate-name=p", "-Csave-temps",
                    "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "--out-dir", out, source], **common)
    found = dict()
    for path in sorted(out.glob("p.p.*.rcgu.o")):
        for name, body, rows in functions(path.read_bytes()):
            found.setdefault(name, (body, rows))
    return found


def decode(image, start, target, rows):
    result = []
    for off, kind, name, addend in rows:
        require(kind in (2, 4, 9, 41, 42) and addend == -4, "unsupported relocation")
        to = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        row = dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, destination=hex(to))
        if kind in (9, 41, 42):
            value = image.relative.get(to)
            row["slot_value"] = hex(value) if value is not None else None
        result.append(row)
    return result


def final(row):
    return int(row.get("slot_value") or row["destination"], 16)


def check(packet, image, records, bodies):
    """Compare every record, its destinations and the controls; return the summary."""
    homes = dict((r["start"], r["symbol"]) for r in records)
    total = fields = inner = flips = shifts = called = same = other = 0
    for r in records:
        start, size, rows = r["start"], r["end"] - r["start"], r["relocations"]
        require(image.extents.get(start) == r["end"], "not a complete FDE")
        source = bodies[r["source_offset"]:r["source_offset"] + size]
        target = image.read(start, size)
        require(hashlib.sha256(source).hexdigest() == r["source_body_sha256"], "source digest")
        require(hashlib.sha256(target).hexdigest() == r["target_body_sha256"], "target digest")
        again = decode(image, start, target, [(x["offset"], x["kind"], x["symbol"], -4) for x in rows])
        plain = [dict((k, v) for k, v in x.items() if k != "callee_equal") for x in rows]
        require(plain == again, "destinations")
        require(compare(source, target, rows)["relocation_qualified"], "bytes differ outside relocation fields")
        seen = dict()
        for x in rows:
            to = final(x)
            # The compiler may fold equal functions here that #115 keeps as separate, equal copies.
            first, equal = seen.setdefault((x["symbol"], x["kind"]), (to, x.get("callee_equal")))
            require(first == to or (equal and x.get("callee_equal")), "one symbol, two destinations")
            called += to in image.extents
            if to in homes:
                require(homes[to] == x["symbol"] or x.get("callee_equal"), "destination matched another function")
                inner += 1
            same += x.get("callee_equal") is True
            other += x.get("callee_equal") is False
        masked = set(b for x in rows for b in range(x["offset"], x["offset"] + 4))
        for at in set(range(size)) - masked:
            bad = bytearray(source)
            bad[at] ^= 1
            require(not compare(bytes(bad), target, rows)["relocation_qualified"], "flip accepted")
            flips += 1
        require(not compare(source, image.read(start + 1, size), rows)["relocation_qualified"], "shift accepted")
        shifts += 1
        total += size
        fields += len(rows)
    return dict(packet=packet.name, functions=len(records), bytes=total, relocation_fields=fields,
                compared_bytes=total - 4 * fields, fields_reaching_a_function=called,
                destinations_inside_packet=inner,
                rebuilt_callee_equals_destination=same, rebuilt_callee_differs=other, rejected_byte_flips=flips, rejected_shifts=shifts)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def callees(image, built, rows):
    """Where the probe also defines the callee, say whether #115 has that body at the destination."""
    for row in rows:
        if row["symbol"] in built:
            body, fields = built[row["symbol"]]
            to = final(row)
            row["callee_equal"] = image.extents.get(to) == to + len(body) and bool(compare(
                body, image.read(to, len(body)), [dict(offset=f[0], kind=f[1], addend=f[3]) for f in fields]
            )["relocation_qualified"])
    return rows


def rebuild(packet, image, spec, source):
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        one, two = (build(packet / source, Path(d)) for d in (a, b))
    names = sorted(set(s["symbol"] for s in spec))
    require(all(one[n] == two[n] for n in names), "builds differ")
    print("rebuilt twice with identical bodies:", len(names), "distinct functions")
    bodies, at, records = b"", dict(), []
    for s in spec:
        body, rows = one[s["symbol"]]
        if s["symbol"] not in at:
            at[s["symbol"]] = len(bodies)
            bodies += body
        start = int(s["start"], 16)
        target = image.read(start, len(body))
        records.append(dict(start=start, end=start + len(body), symbol=s["symbol"],
                            source_offset=at[s["symbol"]], source_body_sha256=digest(body),
                            target_body_sha256=digest(target), relocations=callees(image, one, decode(image, start, target, rows))))
    doc = dict(schema_version=1, target_sha256=TARGET, rustc="1.95.0", flags=FLAGS, records=records)
    return bodies, json.dumps(doc, indent=1) + "\n"


EXPECTED_OFFLINE_EXACT = ['$ python3 research/work-items/RE-001-node115-foundation-seqmap-debug-direct/verify.py', 'rebuilt twice with identical bodies: 1 distinct functions', 'packet: RE-001-node115-foundation-seqmap-debug-direct', 'functions: 2', 'bytes: 264', 'relocation_fields: 14', 'compared_bytes: 208', 'fields_reaching_a_function: 12', 'destinations_inside_packet: 0', 'rebuilt_callee_equals_destination: 2', 'rebuilt_callee_differs: 6', 'rejected_byte_flips: 208', 'rejected_shifts: 2', 'PASS', '$ python3 research/work-items/RE-001-node115-foundation-seqmap-debug-direct/verify.py --static', 'packet: RE-001-node115-foundation-seqmap-debug-direct', 'functions: 2', 'bytes: 264', 'relocation_fields: 14', 'compared_bytes: 208', 'fields_reaching_a_function: 12', 'destinations_inside_packet: 0', 'rebuilt_callee_equals_destination: 2', 'rebuilt_callee_differs: 6', 'rejected_byte_flips: 208', 'rejected_shifts: 2', 'PASS']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

EXPECTED_SPEC_EXACT = [{'id': 'node115-foundation-seqmap-debug-direct-2b47620', 'label': '<SeqMap<K, V> as Debug>::fmt (direct, not through a reference): collect borrowed entries into a sorted L1Map and format it, 32-byte entries, u64 key after the value (layout representative; vtable slot 0x643b660) (0x2b47620)', 'component': 'foundation', 'start': '0x2b47620', 'symbol': '_ZN85_$LT$p..SeqMap$LT$p..KeyLast$LT$3_usize$C$u64$GT$$GT$$u20$as$u20$core..fmt..Debug$GT$3fmt17h67236430b5efda54E'}, {'id': 'node115-foundation-seqmap-debug-direct-4ecf2c0', 'label': '<SeqMap<K, V> as Debug>::fmt (direct, not through a reference): collect borrowed entries into a sorted L1Map and format it, 32-byte entries, u64 key after the value (layout representative; second copy, vtable slot 0x649ce88) (0x4ecf2c0)', 'component': 'foundation', 'start': '0x4ecf2c0', 'symbol': '_ZN85_$LT$p..SeqMap$LT$p..KeyLast$LT$3_usize$C$u64$GT$$GT$$u20$as$u20$core..fmt..Debug$GT$3fmt17h67236430b5efda54E'}]

def spec_exact_mismatch(value):
    return None if value == EXPECTED_SPEC_EXACT else 'spec.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')
    if spec_exact_mismatch(__import__('json').loads((_packet / 'spec.json').read_text())):
        raise SystemExit('spec.json exact mismatch')

def main(packet, source="probe.rs"):
    _exact_packet_check()
    image = Image()
    spec = json.loads((packet / "spec.json").read_text())
    if "--static" not in sys.argv:
        bodies, text = rebuild(packet, image, spec, source)
        if "--write" in sys.argv:
            (packet / "bodies.bin").write_bytes(bodies)
            (packet / "records.json").write_text(text)
        require((packet / "bodies.bin").read_bytes() == bodies, "committed bodies differ")
        require((packet / "records.json").read_text() == text, "committed records differ")
    records = json.loads((packet / "records.json").read_text())["records"]
    require([(s["start"], s["symbol"]) for s in spec] == [(hex(r["start"]), r["symbol"]) for r in records], "spec")
    for key, value in check(packet, image, records, (packet / "bodies.bin").read_bytes()).items():
        print(key + ":", value)
    print("PASS")


if __name__ == "__main__":
    main(Path(__file__).resolve().parent)
