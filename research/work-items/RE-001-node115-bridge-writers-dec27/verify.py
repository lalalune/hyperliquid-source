#!/usr/bin/env python3
"""RE-001 #3917. Predict from separate #115 FDEs, then open the three test windows."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import platform
import struct

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"
UNIT = "RE-001-node115-unit-sweep"
PRETTY = "RE-001-i3929-pretty-un-row"
OLD = "RE-001-i3917-bridge-row-placement"
USD, NONCE, ROW = 0x5afcc70, 0x5afd6b0, 0x44d46b0
# Archive, record, section offset, length, SHA-256 of the unplaced rustc section.
INPUT = {
    USD: (UNIT, 42, 46100, 402, "888e3dd9b02ee2c0d9301113a6efc98b11e99a1e40f1da69e5743622e9a62120"),
    NONCE: (UNIT, 43, 46502, 402, "fdf5622cbf2c1f15ac09fd06cc837806f20e8fb051aeecbe29084bc3d658bfd7"),
    ROW: (PRETTY, 0, 0, 770, "ff95861c45960e38527b8ae3c8d79935e8ff689f3dde83c5798c4da6938ba83a"),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(code, va):
    ins, fields = {}, {}
    check(code, "empty body")
    for i in MD.disasm(code, va):
        at = i.address - va
        ins[at] = i.mnemonic + " " + i.op_str
        if i.bytes[0] == 0xe8 and i.mnemonic == "call":
            kind, pos, size = 4, i.imm_offset, i.imm_size
        elif any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                 for o in i.operands):
            kind = 2 if i.mnemonic == "lea" else 9
            pos, size = i.disp_offset, i.disp_size
        else:
            continue
        check(size == 4 and pos + size == i.size, hex(i.address))
        dest = i.address + i.size + struct.unpack_from("<i", i.bytes, pos)[0]
        fields[at + pos] = (kind, i.mnemonic, dest)
    check(at + i.size == len(code), f"incomplete decode {va:#x}")
    return ins, fields


class HeldOut:
    """Fail on any ELF read touching even one byte of a test body."""
    def __init__(self, stream, text):
        self.seek, self.tell, self._read = stream.seek, stream.tell, stream.read
        base = text["sh_addr"] - text["sh_offset"]
        self.spans = [(a-base, a-base+spec[3]) for a, spec in INPUT.items()]

    def read(self, size=-1):
        start = self.tell()
        check(size >= 0 and all(start+size <= lo or start >= hi for lo, hi in self.spans),
              "test window read during prediction")
        return self._read(size)


class Peers:
    """Only complete non-overlapping peer FDEs can supply text during prediction."""
    def __init__(self, elf):
        self.text = elf.get_section_by_name(".text")
        self.parts = [elf.get_section_by_name(n) for n in (".rodata", ".data.rel.ro")]
        hdr = elf.get_section_by_name(".eh_frame_hdr")
        h, buf = hdr["sh_addr"], hdr.data()
        check(buf[:4] == b"\x01\x1b\x03\x3b", "unexpected unwind encodings")
        self.index = {h+a: h+b for a, b in struct.iter_unpack("<ii", buf[12:])}
        self.eh = elf.get_section_by_name(".eh_frame")
        self.ehdata = self.eh.data()
        self.ins, self.fields = {}, {}
        self.rel = {}
        dyn = elf.get_section_by_name(".dynsym")
        for a, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
            if info == 8:
                self.rel[a] = value
            elif info & 0xffffffff == 6:
                self.rel[a] = dyn.get_symbol(info >> 32).name
        for a, (_, _, _, n, _) in INPUT.items():
            check(self.length(a) == n, "FDE extent " + hex(a))

    def length(self, a):
        p = self.index[a] - self.eh["sh_addr"]
        size, back, delta, n = struct.unpack_from("<IIiI", self.ehdata, p)
        cie = self.ehdata[p+4-back:p+28-back]
        # The two zR / zPLR CIEs here use pcrel sdata4 for initial_location.
        check((cie[9:11] == b"zR" and cie[16] == 27) or
              (cie[9:13] == b"zPLR" and cie[23] == 27), "CIE " + hex(a))
        check(size >= 12 and self.index[a] + 8 + delta == a and n, "FDE " + hex(a))
        return n

    def load(self, a):
        if a not in self.ins:
            n = self.length(a)
            check(all(a+n <= x or a >= x+row[3] for x, row in INPUT.items()), "held out")
            off = a - self.text["sh_addr"]
            check(0 <= off <= self.text["sh_size"] - n, "text extent")
            self.text.stream.seek(self.text["sh_offset"] + off)
            self.ins[a], self.fields[a] = decode(self.text.stream.read(n), a)

    def op(self, a, offset, op):
        self.load(a)
        check(self.ins[a][offset] == op, (hex(a), offset, self.ins[a][offset], op))

    def ref(self, a, off):
        self.load(a)
        return self.fields[a][off][2]

    def data(self, a, n):
        for sec in self.parts:
            off = a - sec["sh_addr"]
            if 0 <= off <= sec["sh_size"] - n:
                sec.stream.seek(sec["sh_offset"] + off)
                return sec.stream.read(n)
        raise ValueError("non-data reference " + hex(a))

    def string(self, slot):
        return self.data(self.rel[slot], int.from_bytes(self.data(slot+8, 8), "little"))

    def key(self, a, offset, size_at, text):
        ptr = self.ref(a, offset)
        check(self.ins[a][offset-3].startswith("lea rsi, [rip") and
              self.data(ptr, len(text)) == text.encode(), (hex(a), text))
        self.op(a, size_at, f"mov edx, {len(text):#x}" if len(text) >= 10 else f"mov edx, {len(text)}")


def type_checks(p):
    # deserialize_struct(name, fields) in the Q reader, including both slice lengths.
    q = 0x36784f0
    check(p.data(p.ref(q, 385), 10) == b"UserAndUsd", "type name")
    p.op(q, 407, "mov ecx, 0xa")
    p.op(q, 412, "mov r9d, 2")
    slots = p.ref(q, 392)
    check([p.string(slots+i) for i in (0, 16)] == [b"user", b"usd"], "USD fields")
    # Both invalid-length branches point at the same two-element derive descriptor.
    n = 0x1f541b0
    for off in (1829, 1917):
        check(p.string(p.ref(n, off)) == b"struct UserAndNonce with 2 elements", "nonce derive")
    for a, b in ((1908, 1966), (2086, 2095)):
        check([p.data(p.ref(n, i), 1) for i in (a, b)] == [b"u", b"n"], "nonce fields")
    for jump, join in ((1912, 1970), (2090, 2099)):
        p.op(n, jump, f"jmp {n+join:#x}")
        p.op(n, join+5, "mov qword ptr [rsp + 0x28], 1")
    for off, s in ((2008, b"missing field"), (2137, b"duplicate field")):
        check(p.data(p.ref(n, off)+1, len(s)) == s, "reader error path")
    fmt = p.rel[p.ref(n, 2061)+24]
    check(p.data(p.ref(fmt, 14), 19) == b"struct UserAndNonce", "visitor vtable")
    p.op(fmt, 18, "mov edx, 0x13")
    p.key(0x5364df0, 331, 335, "Q")
    check(p.ref(0x5364df0, 423) == USD, "Q payload")
    return {"usd_fields": hex(slots), "nonce_visitor": hex(fmt)}


def bindings(p):
    # Immediate adjacent writer of the same ordered row in a different format.
    pairs = ((USD, 0x5afce10, "user", "usd"), (NONCE, 0x5afd850, "u", "n"),
             (ROW, 0x44d4580, "u", "n"))
    maps = {a: {} for a in INPUT}

    def bind(a, role, witnesses, *offsets):
        values = {p.ref(b, j) for b, j in witnesses}
        check(len(values) == 1, "peers disagree on " + role)
        for i in offsets:
            check(i not in maps[a], "duplicate field")
            maps[a][i] = role, witnesses, next(iter(values))

    for a, peer, k1, k2 in pairs:
        lo, hi = sorted((a, peer))
        check((lo + p.length(lo) + 15) & ~15 == hi, "row adjacency")
        small = a == ROW
        f1, f2 = (119, 216) if small else (127, 204 if a == USD else 201)
        p.key(peer, f1, f1+4, k1)
        p.key(peer, f2, f2+4, k2)
        p.op(peer, 14 if small else 16, "mov r15, rsi")
        for at in ((42, 89) if small else (46, 96)):
            p.op(peer, at, "mov edx, 2")
        if small:
            p.op(peer, 170, "mov esi, 0x2a")
            p.op(peer, 175, "mov ecx, 0x14")
        else:
            check(p.data(p.ref(peer, 157), 7) == b"Address", "newtype name")
            p.op(peer, 166, "mov ecx, 7")
        p.op(peer, 146 if small else 150, "lea rdx, [r15 + 8]" if small else "lea r8, [r15 + 8]")
        p.op(peer, 239 if small else 191 if a == USD else 224,
             "mov r15, qword ptr [r15]" if a == USD else "mov rdx, qword ptr [r15]")
        check(p.ref(peer, f1+13) == p.ref(peer, f2+13), "paired key calls")
        bind(a, k1, [(peer, f1)], 87 if small else 81)
        bind(a, k2, [(peer, f2)], 222 if small else 212)

    d, nonce = 0x5afebd0, 0x5b04fe0
    p.key(d, 81, 88, "destination")
    p.key(d, 212, 219, "usd")
    p.op(d, 224, "mov rcx, rbx")
    p.key(nonce, 269, 276, "nonce")
    p.op(nonce, 262, "lea rcx, [rbx + 0x48]")
    check(p.ref(d, 212) == p.ref(0x5afce10, 204), "shared usd")
    bind(USD, "usd entry", [(d, 228)], 228)
    bind(NONCE, "nonce entry", [(nonce, 282)], 228)
    for a in (USD, NONCE):
        helper = maps[a][228][2]
        check(p.ref(helper, 18) == p.ref(d, 94), "entry key helper")
        reg = "rbx" if a == USD else "r14"
        p.op(helper, 11, f"mov {reg}, rcx")
        p.op(helper, 28 if a == USD else 73, f"mov rdi, qword ptr [{reg}]")
        for i, role in ((94, "key"), (195, "address"), (265, "end object"), (309, "reserve"),
                        (328, "panic text"), (335, "panic site"), (346, "panic slot"),
                        (373, "reserve"), (392, "add site"), (398, "add slot")):
            bind(a, role, [(d, i)], i)

    # Two 707-byte address/USD writers bracket the 770-byte inline decimal case.
    twins = (0x44d3d10, 0x44d5f70)
    for peer, k in zip(twins, ("user", "destination")):
        p.key(peer, 87, 94, k)
        p.key(peer, 222, 229, "usd")
    for b, at in ((d, 108), (twins[0], 114), (twins[1], 114)):
        p.op(b, at, "lea rdx, [rbx + 8]")
        p.op(b, at+73, "mov esi, 0x2a")
        p.op(b, at+78, "mov ecx, 0x14")
    for role, j, offsets in (
        ("key", 100, [100, 235]), ("address", 201, [201]), ("memcpy slot", 373, [403]),
        ("panic text", 584, [536]), ("panic site", 591, [543]), ("panic slot", 602, [554]),
        ("add site", 684, [747]), ("add slot", 690, [753]),
        ("sub site", 697, [760]), ("sub slot", 703, [766])):
        bind(ROW, role, [(b, j) for b in twins], *offsets)
    bind(ROW, "reserve", [(b, i) for b in twins for i in (445, 529, 565, 629, 668)],
         477, 584, 623, 659, 695, 731)
    calls = []
    for b, j, disp in ((0x44cd620, 413, "8"), (0x44ce360, 371, "0x20")):
        p.key(b, j, j+7, "nonce")
        check(p.ref(b, j+13) == p.ref(twins[0], 100), "nonce key")
        p.op(b, j+73, "mov rdi, qword ptr [r15]")
        p.op(b, j+76, f"mov rsi, qword ptr [rbx + {disp}]")
        calls.append((b, j+81))
    bind(ROW, "nonce decimal", calls, 304)
    dec = maps[ROW][304][2]
    p.op(dec, 20, "cmp rsi, 0x2710")
    check(p.data(p.ref(dec, 51), 200) == b"".join(b"%02d" % i for i in range(100)), "digits")
    return maps


def predict(p, work):
    for a in INPUT:
        try:
            p.load(a)
        except ValueError as error:
            check(str(error) == "held out", "unexpected read failure")
        else:
            raise ValueError("test body available as peer")
    print("rejected all three test bodies as witnesses")
    types = type_checks(p)
    maps = bindings(p)
    bodies, log = [], []
    for a, (folder, index, off, n, digest) in INPUT.items():
        src = (work / folder / "bodies.bin").read_bytes()[off:off+n]
        check(sha(src) == digest, "unplaced compiler section")
        ins, refs = decode(src, a)
        check(refs.keys() == maps[a].keys(), "exact operand set")
        pretty = a == ROW
        check(ins[28 if pretty else 25] == "mov rbx, rdi" and
              ins[114 if pretty else 108] == "lea rdx, [rbx + 8]" and
              ins[187 if pretty else 181] == "mov esi, 0x2a" and
              ins[192 if pretty else 186] == "mov ecx, 0x14", "address row+8")
        check(ins[300 if pretty else 224] ==
              ("mov rsi, qword ptr [rbx]" if pretty else "mov rcx, rbx"), "word at zero")
        for i in ((87, 222) if pretty else (81, 212)):
            key = maps[a][i][0]
            check(ins[i+7] == f"mov edx, {len(key)}", "key width")
        dests = {role: x for role, _, x in maps[a].values()}
        check(all(dests[role] == x for role, _, x in maps[a].values()), "shared role")
        for role, line, col in (("panic site", 664, 42), ("add site", 2022, 9), ("sub site", 2032, 9)):
            if role in dests:
                site = dests[role]
                check(p.string(site).endswith(b"serde_json/src/ser.rs") and
                      struct.unpack("<II", p.data(site+16, 8)) == (line, col), role)
        check(p.data(dests["panic text"], 40) == b"internal error: entered unreachable code", "panic")
        if pretty:
            check(p.rel[dests["memcpy slot"]] == "memcpy", "dynamic symbol")
        out = bytearray(src)
        fields = []
        for i, (kind, op, _) in refs.items():
            role, peers, x = maps[a][i]
            check(all(p.fields[b][j][:2] == (kind, op) for b, j in peers), role)
            check(src[i:i+4] == bytes(4), "nonzero input")
            if kind == 4:
                p.length(x)
            if kind == 9:
                check(x in p.rel, "missing slot")
            struct.pack_into("<i", out, i, x-a-i-4)
            fields.append(dict(offset=i, kind=kind, role=role, original=src[i:i+4].hex(),
                               assigned=out[i:i+4].hex(), destination=hex(x),
                               via=[f"{b:#x}+{j}" for b, j in peers]))
        log.append(dict(va=hex(a), bytes=n, archive=folder, record=index, source_offset=off,
                        original_sha256=digest, placed_offset=sum(len(b[1]) for b in bodies),
                        placed_sha256=sha(out), fields=fields))
        bodies.append((src, bytes(out)))
    # Real alternatives. In this other 'nonce' writer rsi is a serializer, not the integer.
    other = 0x44ef480
    p.key(other, 1125, 1134, "nonce")
    p.op(other, 1216, "mov rsi, r15")
    wrong = ((USD, 228, p.ref(0x5b04fe0, 282)), (USD, 212, p.ref(0x44d3d10, 222)),
             (NONCE, 81, p.ref(0x44d4580, 119)), (NONCE, 212, p.ref(0x44d4580, 216)),
             (NONCE, 228, p.ref(0x5afebd0, 228)), (ROW, 304, p.ref(other, 1220)),
             (ROW, 304, p.ref(0x3c39420, 304)), (ROW, 747, p.ref(0x3c39420, 747)),
             (ROW, 760, p.ref(0x3c39420, 760)))
    for _, off, alt in wrong[-2:]:
        site = maps[ROW][off][2]
        check(p.string(alt) == p.string(site) and p.data(alt+16, 8) == p.data(site+16, 8),
              "overflow control must identify the same source coordinate")
    return bodies, dict(target=TARGET, types=types, records=log), wrong


def rows(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def compare(root, work, elf, bodies, result, wrong):
    # Only now consult target windows, registry and prior observations.
    registry = json.loads((root / "research/byte-windows.json").read_bytes())
    check(registry["targets"]["node115"] == dict(path=NODE, sha256=TARGET), "registry")
    audit = rows(work / "RE-001-node115-identity-gate-scopes/missing.tsv")
    scope = {int(t["address"], 0): t for t in audit if t["component"] == "bridge"}
    old = json.loads((work / OLD / "records.json").read_bytes())["records"]
    section = elf.get_section_by_name(".text")
    for a, (src, placed), row in zip(INPUT, bodies, result["records"], strict=True):
        section.stream.seek(section["sh_offset"] + a - section["sh_addr"])
        actual = section.stream.read(len(src))
        diff = [i for i, (u, v) in enumerate(zip(src, actual, strict=True)) if u != v]
        after = [i for i, (u, v) in enumerate(zip(placed, actual, strict=True)) if u != v]
        print(f"{a:#x} {len(src)-len(diff)}/{len(src)} -> {len(src)-len(after)}/{len(src)} "
              f"fields={len(row['fields'])} raw mismatches after={after} sha256={sha(placed)}")
        check(placed == actual, "whole-body comparison")
        s = scope[a]
        path = "research/byte-windows/" + s["file"]
        check(path in registry["shards"], "inactive shard")
        entries = json.loads((root / path).read_bytes())["windows"]
        win, = (item for item in entries if item["start"] == a)
        prior = win["prior_candidate"]
        check(win["id"] == s["window_id"] and win["end"] == a + len(src) and
              win["source"]["path"] == f"research/work-items/{OLD}/placed.bin" and
              win["target_body_sha256"] == win["source"]["body_sha256"] == sha(actual) and
              win["evidence"] == f"research/work-items/{OLD}/records.json", "current window")
        folder, index, off, n, digest = INPUT[a]
        origin = f"research/work-items/{folder}"
        check(prior["source"] == dict(path=origin+"/bodies.bin", encoding="binary", offset=off,
                                      length=n, body_sha256=digest), "prior candidate")
        record = json.loads((work / folder / "records.json").read_bytes())["records"][index]
        check(record["start"] == a and record["end"] == a+n and record["source_body_sha256"] == digest and
              record["target_body_sha256"] == sha(actual), "archived evidence")
        check([(x["offset"], x["kind"], x["addend"]) for x in record["relocations"]] ==
              [(x["offset"], x["kind"], -4) for x in row["fields"]], "compiler relocations")
        check(len(diff) == int(s["differing"]) and len(row["fields"]) == int(s["fields"]) and
              n-len(diff) == record["comparison"]["raw_equal_bytes"], "original negatives")
        prev, = (x for x in old if x["start"] == a)
        row["prior_self"] = [x["offset"] for x in prev["placements"] if int(x["witness"], 0) == a]
        check(len({x["witness"] for x in prev["placements"]} &
                  {site.split("+")[0] for field in row["fields"] for site in field["via"]}) == 0,
              "reused old predictor for this row")
        row["raw_differences_before"] = diff
        row["raw_differences_after"] = after
        _, seen = decode(actual, a)
        for f in row["fields"]:
            i, dest = f["offset"], int(f["destination"], 0)
            check(seen[i][2] == dest and actual[i:i+4].hex() == f["assigned"], "field mismatch")
            for j in range(i, i+4):
                bad = bytearray(placed)
                bad[j] ^= 1
                check(bad != actual, "accepted changed field byte")
            f["checks"] = "destination,bytes,4 flips"
        row["wrong_choices"] = []
        for body, i, x in wrong:
            if body == a:
                bad = bytearray(placed)
                struct.pack_into("<i", bad, i, x-a-i-4)
                delta = [j for j in range(n) if bad[j] != actual[j]]
                check(delta, "accepted wrong destination")
                row["wrong_choices"].append([i, hex(x), delta])
        print("  prior same-body offsets", row["prior_self"], "wrong choices rejected", row["wrong_choices"])
    check([len(x["prior_self"]) for x in result["records"]] == [2, 2, 5], "prior scope")
    published = rows(work / "RE-001-node115-ownership-rules/types.tsv")
    for k, step in (("UserAndUsd", "T4"), ("UserAndNonce", "T3")):
        t, = (x for x in published if x["type"] == k)
        check((t["owner"], t["step"], t["strength"]) == ("bridge", step, "probable"), k)
        print(f"R1 {k} bridge probable ({step})")
    n = sum(len(b) for _, b in bodies)
    count = sum(len(x["fields"]) for x in result["records"])
    different = sum(len(x["raw_differences_before"]) for x in result["records"])
    print(f"{len(bodies)}/3 exact, {n-different} -> {n}/{n} bytes, {count}/46 disjoint, "
          f"{4*count} field byte controls, {len(wrong)} wrong choices rejected")


EXPECTED_README_MD_EXACT = ['# RE-001 · #3917 · Three bridge writers from disjoint peers', '', 'Linux x86-64 node #115, ELF virtual addresses, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference tree `3a2ab957b183a2955a8848616ff36a956d078d9c`, component `bridge`.', 'Static comparison only. No execution of captured code.', '', '**All 46 operands can be predicted without reading any of the three bodies as a witness.**', 'The [scope audit](../RE-001-node115-identity-gate-scopes/missing.tsv) describes', 'the original unplaced sections. The live registry already points to', '[bridge-row-placement](../RE-001-i3917-bridge-row-placement/README.md) for', 'three exact bodies under foundation / vendored-crates. That proof used 37', 'external operands and nine observations of the tested bodies themselves.', 'This replay replaces the witness sets for all three. The resulting bytes are', 'identical to the registered placements. Additional registry coverage is zero.', '', '| Start | Bytes | Original equal | Predicted equal | Fields | Prior same-body offsets |', '| --- | ---: | ---: | ---: | ---: | --- |', '| `0x5afcc70` | 402 | 355 | 402 | 13 | 81, 212 |', '| `0x5afd6b0` | 402 | 355 | 402 | 13 | 212, 228 |', '| `0x44d46b0` | 770 | 696 | 770 | 20 | 87, 222, 304, 747, 760 |', '| Total | 1,574 | 1,406 | 1,574 | 46 | 9 |', '', '## Inputs and reproduction', '', 'From the tree root with Python 3.12.14, Capstone 5.0.7 (x86-64, Intel,', 'detail enabled) and pyelftools 0.33, run the following offline.', '', '```sh', 'ROOT="$PWD"', 'P=research/work-items/RE-001-node115-bridge-writers-dec27', 'python3 -B "$P/verify.py" --root "$ROOT"', '(cd "$P" && shasum -a 256 -c MANIFEST.sha256)', '```', '', 'For a detached packet, run from its output tree with `ROOT` set to the', "absolute reference root. Otherwise the default is the script's `parents[3]`.", 'Adding `--write` regenerates only [records.json](records.json) and', '[placed.bin](placed.bin) beside the script after the comparisons pass.', 'The default checks both files and the five manifest entries. See [offline.log](offline.log).', '', '* [Unit sweep](../RE-001-node115-unit-sweep/README.md) records 42 and 43,', '  `bodies.bin` offsets 46100 and 46502, come from the six-unit', '  [UserUsd and UserNonce derives](../RE-004-i3908-p02g-order-core-pretty/harness/l/src/body.rs).', '* [Pretty row](../RE-001-i3929-pretty-un-row/README.md) record 0,', '  `bodies.bin` offset 0, comes from [write_row](../RE-001-i3929-pretty-un-row/probe.rs)', '  with the borrowed Vec address and decimal profiles and inline threshold 250.', '', 'These are archived Rust 1.95.0 ThinLTO sections. No new build was performed.', 'The verifier pins each unplaced SHA-256, checks the actual FDE start and range', 'against the complete section, and decodes its zero operands. It hashes the', 'ELF for authentication. During prediction a guarded ELF stream rejects', 'any read overlapping even one byte of any test range.', 'It constructs all candidates before opening the test windows, registry,', 'original records or prior placements. Only the original compiler sections', 'supply code. No masks, padding, trimming or prior placed binary input.', '', '## How to reproduce a field', '', 'In each record, offsets are decimal byte offsets from the indicated VA.', '`via` lists peer FDE starts plus **operand** offsets. Decode each peer', 'instruction from its FDE start and add the signed displacement to its end.', 'All 112 references are checked. Witnesses for a field must agree. Encode that destination minus', '`(writer VA + offset + 4)` as signed little-endian i32. Kinds 2, 4 and 9', 'are PC32, PLT32 and GOTPCREL with addend −4. For kind 9 the destination is', 'the slot. `original` and `assigned` are bytes in file order. The verifier', 'checks the compiler relocation list, each decoded destination, both raw', 'comparisons and the complete concatenation in table order. The original', '168 unequal byte offsets are retained. No bytes differ after placement.', '', '* **Key copies.** The adjacent MessagePack writers have arity two, the', '  same ordered keys, address at +8 and qword at +0. The next aligned', '  functions `0x5afce10` and `0x5afd850` give `user,usd` at', '  `0x459fa4,0x93eafc` and `u,n` at `0x93e6fd,0x93eaff`.', '  The immediately preceding `0x44d4580` gives `0x7d1144,0x7d0933`.', '  Equal strings in a different pool are distinguishable.', '* **402-byte writers.** The `destination,usd` writer `0x5afebd0` supplies the', '  common address, formatting, reserve and panic roles. Its `usd` entry', '  at +228 calls `0x507d670`. The spelled-out `nonce` in `0x5b04fe0`', '  instead calls `0x506b0f0` at +282. Both pass through the same key helper', '  and load a qword from the supplied value pointer.', '* **770-byte writer.** The bracketing address/USD writers `0x44d3d10` and', '  `0x44d5f70` agree on the shared roles, including both overflow locations', '  `0x648cff8` and `0x648cfe0`. The inline `nonce` paths in `0x44cd620`', '  and `0x44ce360` pass a qword in RSI to `0x43cdf40`, which compares with', '  10000 and references the digit pairs 00 through 99.', '', 'All 184 field-byte flips fail full equality. The nine `wrong_choices`', 'triples give offset, alternative destination and resulting differing offsets.', 'They include crossed entry calls, alternate literal copies, the `nonce`', 'path at `0x44ef480` with a serializer in RSI, and the decimal and overflow', 'operands of `0x3c39420`. Both alternate overflow records even have the', 'same file, line and column as the selected records.', '', '## R1 and limits', '', 'Under [R1](../RE-001-node115-ownership-rules/rules.md) the full outer field', 'set decides. Each writer supplies both keys and values, including 20 address', 'bytes with 42 bytes of scratch. In `0x36784f0` the ten-byte name', '`UserAndUsd` accompanies the two relocated strings at `0x648c390`.', 'The Q branch of `0x5364df0` calls `0x5afcc70`. In `0x1f541b0` two', 'length errors cite `struct UserAndNonce with 2 elements`, both missing', 'and duplicate field paths select one-byte `u` or `n`, and the visitor', 'slot leads to `0x292ce10` naming the same struct. The earlier', '[withdrawal paths](../RE-001-i3917-bridge-row-placement/paths.log) separately', 'support both u/n writers.', '', 'The [type rulings](../RE-001-node115-ownership-rules/types.tsv) bound', 'all three to **probable bridge**. UserAndNonce rests on T3 holders.', 'UserAndUsd rests on T4 review because generic holders leave T3 silent.', 'This supports the published USD answer and the two tentative nonce rows.', 'Unique nominal types, exhaustive holders and independent whole-link layout', 'remain open. Peer VAs are measurements of this one ELF. No gate or ownership', 'change is requested. A next check is whether a reconstructed link can choose', 'these duplicate literal and panic locations without peer addresses.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--write", action="store_true", help="regenerate records.json and placed.bin here")
    args = parser.parse_args()
    root = args.root.resolve()
    work = root / "research/work-items"
    print("RE-001 #3917 bridge writers | Linux x86-64 node #115 |", TARGET)
    print('python3 -B research/work-items/RE-001-node115-bridge-writers-dec27/verify.py --root "$ROOT"')
    print("Python", platform.python_version(), "Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    with (root / NODE).open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == TARGET, "node digest")
        f.seek(0)
        elf = ELFFile(f)
        check(elf["e_machine"] == "EM_X86_64" and elf.little_endian and elf.elfclass == 64, "ELF")
        guarded = HeldOut(f, elf.get_section_by_name(".text"))
        peers = Peers(ELFFile(guarded))
        bodies, result, wrong = predict(peers, work)
        output = b"".join(body for _, body in bodies)
        count = sum(len(field["via"]) for row in result["records"] for field in row["fields"])
        print("test windows blocked during prediction,", len(peers.ins), "separate FDEs decoded,",
              count, "witness references")
        print("before comparison placed.bin", sha(output))
        compare(root, work, elf, bodies, result, wrong)
    files = {"placed.bin": output, "records.json": (json.dumps(result, separators=(",", ":"))+"\n").encode()}
    for name, data in files.items():
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            check((HERE/name).read_bytes() == data, name)
    if not args.write:
        manifest = "".join(f"{sha((HERE/name).read_bytes())}  {name}\n" for name in
                           sorted([*files, "README.md", "verify.py", "offline.log"]))
        check((HERE/"MANIFEST.sha256").read_text() == manifest, "manifest")


if __name__ == "__main__":
    main()
