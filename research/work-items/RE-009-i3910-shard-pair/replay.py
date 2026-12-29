#!/usr/bin/env python3
"""RE-009 #3910. No reads of either predicate or either frame during placement."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import re
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__
D = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PCS = (0x43cd5b0, 0x59dbff0)
BIN = Path("artifacts/node/115/hl-node")
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(b):
    return sha256(b).hexdigest()


def word(b, i):
    return struct.unpack_from("<i", b, i)[0]


def one(it):
    x, = it
    return x


def reject(f, *args):
    try:
        f(*args)
    except (AssertionError, ValueError):
        return
    raise AssertionError(f"{f.__name__} accepted corruption")


def headers(elf):
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    h, base = hdr.data(), hdr["sh_addr"]
    assert h[:4] == b"\1\x1b\3\x3b"
    fde = {base+i: base+j for i, j in struct.iter_unpack("<ii", h[12:])}
    assert len(fde) == word(h, 8) == 135313
    return fde


def masked(raw, obj, fill):
    # Use only section geometry and the independent unwind index here.
    elf = ELFFile(BytesIO(raw))
    fde = headers(elf)
    offsets = {}
    b = bytearray(raw)
    for pc in PCS:
        for section, address, data in [(".text", pc, "body"), (".eh_frame", fde[pc], "fde")]:
            s = elf.get_section_by_name(section)
            off = s["sh_offset"] + address-s["sh_addr"]
            n = len(bytes.fromhex(obj[data]))
            assert s["sh_offset"] <= off <= s["sh_offset"]+s["sh_size"]-n
            offsets[address] = (off, n)
            b[off:off+n] = bytes([fill])*n
    return bytes(b), offsets


class View:
    def __init__(self, data, blocked):
        elf = ELFFile(BytesIO(data))
        self.blocked = blocked
        self.segs = [(s["p_vaddr"], s["p_vaddr"]+s["p_filesz"], s["p_offset"]-s["p_vaddr"])
                     for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.data = data
        self.frames = headers(elf)
        self.ordered = sorted(self.frames)
        self.frame_order = sorted(self.frames.values())
        self.sizes = {}
        for a, f in self.frames.items():
            if a not in PCS:
                head = self.read(f+8, 8)
                assert f+8+word(head, 0) == a
                self.sizes[a] = word(head, 4)
        text = elf.get_section_by_name(".text")
        self.text, self.start = text.data(), text["sh_addr"]
        ro = elf.get_section_by_name(".rodata")
        self.rodata, self.ro_base = ro.data(), ro["sh_addr"]
        got = elf.get_section_by_name(".got")
        a, b = got["sh_addr"], got["sh_addr"]+got["sh_size"]
        self.rel, self.slots = {}, {}
        dyn = elf.get_section_by_name(".dynsym")
        for p, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
            kind = info & 0xffffffff
            if kind == 8:
                self.rel[p] = add
            if a <= p < b and kind in (6, 8):
                self.slots[p] = add if kind == 8 else dyn.get_symbol(info >> 32).name
        self.proofs = []

    def read(self, a, n):
        assert all(a+n <= p or p+size <= a for p, (_, size) in self.blocked.items()), "withheld"
        off = one(a+d for lo, hi, d in self.segs if lo <= a and a+n <= hi)
        return self.data[off:off+n]

    def edge(self, pc, site, op="lea"):
        code = self.read(pc, self.sizes[pc])
        ins = list(MD.disasm(code, pc))
        assert ins[-1].address + ins[-1].size == pc+len(code)
        x = one(i for i in ins if i.address+i.size == pc+site+4)
        assert x.mnemonic == op
        if op == "lea":
            assert x.disp_size == 4 and x.operands[1].mem.base == cs.x86.X86_REG_RIP
        else:
            assert x.bytes[0] == 0xe8 and x.size == 5
        addr = pc+site+4+word(code, site)
        self.proofs.append(dict(owner=pc, size=len(code), field=site, instruction=x.bytes.hex(), to=addr))
        return addr

    def locations(self, file):
        addr = one({v for v in self.rel.values() if self.ro_base <= v < self.ro_base+len(self.rodata) and
                    self.rodata.startswith(file, v-self.ro_base)})
        assert self.read(addr, len(file)) == file
        return {p: self.read(p, 24) for p, v in self.rel.items() if v == addr and
                self.read(p+8, 8) == struct.pack("<Q", len(file))}

    def survey(self, wanted):
        refs = defaultdict(list)
        for m in re.finditer(b"[\xe8\xe9]|\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", self.text):
            i = m.end()
            if i+4 > len(self.text):
                continue
            site = self.start+i
            dest = site+4+word(self.text, i)
            if dest not in wanted:
                continue
            parent = self.ordered[bisect_right(self.ordered, site)-1]
            assert parent not in PCS and site+4 <= parent+self.sizes[parent]
            refs[dest].append(site)
        for slot, dest in self.rel.items():
            if dest in wanted:
                refs[dest].append(slot)
        return refs

    def frame(self, pc, obj):
        value = bytearray.fromhex(obj["fde"])
        f = self.frames[pc]
        idx = self.frame_order.index(f)
        left, right = self.frame_order[idx-1], self.frame_order[idx+1]
        assert left+4+word(self.read(left, 4), 0) == f and f+len(value) == right
        cie = one({a+4-word(self.read(a+4, 4), 0) for a in (left, right)})
        rust_cie = bytes.fromhex(obj["cie"])
        assert self.read(cie, len(rust_cie)) == rust_cie and rust_cie[9:12] == b"zR\0"
        assert value[16] == 0 and len(value) == 80 and word(value, 12) == 2437
        struct.pack_into("<Ii", value, 4, f+4-cie, pc-(f+8))
        return bytes(value), dict(address=f, cie=cie, before=left, after=right)


def location_tuple(raw):
    return struct.unpack_from("<ii", raw, 16)


def place(pc, obj, bindings):
    result = bytearray.fromhex(obj["body"])
    assert len(result) == 2437
    rows = []
    for off, t, addend, sym in obj["fields"]:
        assert addend == -4 and result[off:off+4] == bytes(4)
        assert t == (4 if sym == obj["helper"] else 2 if sym in obj["locations"] else 9)
        base = bindings[sym]
        disp = base+addend-(pc+off)
        struct.pack_into("<i", result, off, disp)
        rows.append(dict(offset=off, kind=t, addend=addend, symbol=sym, base=base, displacement=disp))
    ins = list(MD.disasm(result, pc))
    assert ins[-1].address+ins[-1].size == pc+len(result)
    for r in rows:
        i = one(x for x in ins if x.address+x.size == pc+r["offset"]+4)
        if r["kind"] == 4:
            assert i.mnemonic == "call" and i.operands[0].imm == r["base"]
        else:
            assert i.mnemonic == ("lea" if r["kind"] == 2 else "call")
            assert any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands)
            assert i.address+i.size+i.disp == r["base"]
    assert Counter(r["kind"] for r in rows) == {2: 8, 4: 6, 9: 11}
    return bytes(result), rows


def predict(node, obj, witnesses):
    by_label = {}
    for w in witnesses:
        a = w["start"]
        assert node.sizes[a] == w["end"]-a and sha(node.read(a, node.sizes[a])) == w["target_body_sha256"]
        by_label[w["label"]] = a
    got = {}
    for sym in {s for _, k, _, s in obj["fields"] if k == 9}:
        value = "bcmp" if sym == "bcmp" else by_label["rustc 1.95.0 "+sym]
        got[sym] = one(a for a, target in node.slots.items() if target == value)
    # Derive which caller owns each start independently of the two callees.
    assert node.edge(0x44699c0, 0xea, "call") == PCS[0]
    assert node.edge(0x5a007c0, 0x143, "call") == node.edge(0x5a007c0, 0x1c9, "call") == PCS[1]
    # Find linked copies of the exact function and Location records produced
    # by the compiler. No input from the previous guard packet or its fields.
    code = bytes.fromhex(obj["helper_body"])
    helpers = [a for a, n in node.sizes.items() if n == len(code) and node.read(a, n) == code]
    locations = {k: bytes.fromhex(v["value"]) for k, v in obj["locations"].items()}
    path = one({v["file"].encode() for v in obj["locations"].values()})
    rows = node.locations(path)
    wanted = {a for a, v in rows.items() if v in locations.values()}
    refs = node.survey(set(helpers) | wanted)
    vacant = [a for a in helpers if not refs[a]]
    unused = {a: rows[a] for a in wanted if not refs[a]}
    assert len(wanted) == 82 and len(helpers) == 11 and len(vacant) == 2 and len(unused) == 10
    assert all(len(refs[a]) == 6 for a in helpers if a not in vacant)
    assert Counter(unused.values()) == {value: 2 for value in locations.values()}
    # Compiler data section order. The first row is separate in the node.
    by_ordinal = sorted(locations, key=lambda x: int(x.rsplit(".", 1)[1]))
    first, *rest = by_ordinal
    assert [location_tuple(locations[k]) for k in by_ordinal] == [
        (1129, 36), (1811, 73), (1509, 20), (1509, 33), (1497, 33)]
    # The first bracket lies immediately between two independent LEAs. The
    # other spans the rate-limit Location and a subsequent vtable reference.
    bounds = [(node.edge(0x43cd290, 0x2de), node.edge(0x43cea10, 0x14)),
              (node.edge(0x59db990, 0x220), node.edge(0x59dcd70, 0x19))]
    assert location_tuple(rows[bounds[0][0]]) == (461, 55)
    # The 4-entry bounds-check pool is adjacent to an alloc::string Location
    # in the first unit and immediately precedes a guard table in the second.
    left = node.edge(0x43ce420, 0x4fc)
    assert location_tuple(node.read(left, 24)) == (2916, 14)
    assert node.read(node.rel[left], 80).startswith(path.split(b"core/src/")[0]+b"alloc/src/string.rs")
    right = node.edge(0x5a007c0, 0x216)
    assert right == node.edge(0x5a007c0, 0x240)
    quartets = [left+24, right-96]
    assert node.rel[quartets[0]+96+24] == 0x43cce10 and node.rel[right+24] == 0x59dbc20
    # Pair the remaining SIMD functions using a different method's compiler
    # Location. Both have a 497-byte split routine as immediate predecessor.
    anchors = {}
    for a in vacant:
        prev = node.ordered[node.ordered.index(a)-1]
        assert node.sizes[prev] == 497 and (prev+497+15) & ~15 == a
        at = node.edge(prev, 0x1db)
        assert location_tuple(rows[at]) == (521, 55)
        anchors[a] = at
    assembled, unwind, records = bytearray(), bytearray(), []
    for i, pc in enumerate(PCS):
        lo, hi = bounds[i]
        selected = one(a for a, v in unused.items() if v == locations[first] and lo < a < hi)
        if i == 0:
            assert lo+24 == selected and selected+24 == hi
        # Skip exactly the intervening split Location where present.
        pred = selected-24
        if location_tuple(rows[pred]) == (461, 55):
            pred -= 24
        helper = one(a for a, q in anchors.items() if q == pred)
        assignment = {first: selected, **{sym: quartets[i]+j*24 for j, sym in enumerate(rest)}}
        assert all(unused[at] == locations[name] for name, at in assignment.items())
        bindings = got | assignment | {obj["helper"]: helper}
        body, fields = place(pc, obj, bindings)
        frame, meta = node.frame(pc, obj)
        meta.update(source_offset=len(unwind), size=len(frame), placed_sha256=sha(frame))
        records.append(dict(start=pc, end=pc+len(body), source_offset=len(assembled),
                            placed_sha256=sha(body), fields=fields, relocations=[],
                            bracket=bounds[i], nearby_split_location=pred, frame=meta))
        assembled.extend(body)
        unwind.extend(frame)
    assert {x["base"] for r in records for x in r["fields"] if x["kind"] == 2} == set(unused)
    assert {x["base"] for r in records for x in r["fields"] if x["kind"] == 4} == set(vacant)
    proof = dict(target_sha256=DIGEST, records=records, anchors=node.proofs, helper_anchors=anchors,
                 simd_candidates=helpers, candidate_references={a: refs[a] for a in sorted(wanted | set(helpers))})
    return bytes(assembled), bytes(unwind), proof

def equal(x, y):
    assert len(x) == len(y)
    return sum(a == b for a, b in zip(x, y))


def exact(value, target):
    assert len(value) == len(target) and value == target


def fault_checks(value, target):
    for i in range(len(value)):
        altered = bytearray(value)
        altered[i] ^= 1
        reject(exact, altered, target)
    for amount in (1, 2, 4, 8, 16):
        reject(exact, value[amount:], target)
        reject(exact, value[:-amount], target)
        reject(exact, value[amount:]+bytes(amount), target)
        reject(exact, bytes(amount)+value[:-amount], target)


def verify(raw, hidden, result, obj):
    code, frames, record = result
    before = bytes.fromhex(obj["body"])
    rust_fde = bytes.fromhex(obj["fde"])
    # The earlier partial output enters only after both new predictions.
    wave = Path("research/work-items/RE-009-i3910-storage-relocations-wave4/placed.bin").read_bytes()
    assert sha(wave) == "92a73cfbcf53b0751d55b49ac8f9ef9ace0a1473e70b3e8c2aa04caa97dbc1d1"
    assert len(code) == 4874 and len(frames) == 160
    for i, r in enumerate(record["records"]):
        a, meta = r["start"], r["frame"]
        f = meta["address"]
        off, n = hidden[a]
        q, k = hidden[f]
        dst, saved = raw[off:off+n], raw[q:q+k]
        predicted = code[r["source_offset"]:r["source_offset"]+n]
        frame = frames[meta["source_offset"]:meta["source_offset"]+k]
        exact(predicted, dst)
        exact(frame, saved)
        assert word(saved, 0)+4 == k and word(saved, 8)+f+8 == a and word(saved, 12) == n
        prior_off = (61647, 77817)[i]
        prior = wave[prior_off:prior_off+n]
        # All and only the references unresolved in Wave 4 were zero.
        check = bytearray(predicted)
        for field in r["fields"]:
            if field["kind"] != 9:
                site = field["offset"]
                check[site:site+4] = bytes(4)
        assert check == prior
        meta.update(raw_equal=equal(rust_fde, saved), placed_equal=equal(frame, saved))
        r.update(raw_equal=equal(before, dst), prior_equal=equal(prior, dst),
                 placed_equal=equal(predicted, dst), prior_offset=prior_off,
                 prior_sha256=sha(prior), target_sha256=sha(dst))
        print(hex(a), "code raw / Wave 4 / placed", r["raw_equal"], r["prior_equal"],
              r["placed_equal"], "of", n, "fields", len(r["fields"]))
        print(hex(f), "frame raw / placed", meta["raw_equal"], meta["placed_equal"],
              "of", k, "CIE", hex(meta["cie"]), "zR, no LSDA")
        fault_checks(predicted, dst)
        fault_checks(frame, saved)
        for field in r["fields"]:
            site = field["offset"]
            for shift in (-1, 1):
                trial = bytearray(predicted)
                struct.pack_into("<i", trial, site, field["displacement"]+shift)
                reject(exact, trial, dst)
        # Switch full symbol classes, never individual uses of one symbol.
        own = {x["symbol"]: x["base"] for x in r["fields"]}
        other = {x["symbol"]: x["base"] for x in record["records"][1-i]["fields"]}
        distinct = [sym for sym in own if own[sym] != other[sym]]
        assert len(distinct) == 6
        for bits in range(1, 1 << len(distinct)):
            mapping = dict(own)
            for j, symbol in enumerate(distinct):
                if bits & (1 << j):
                    mapping[symbol] = other[symbol]
            changed, _ = place(a, obj, mapping)
            reject(exact, changed, dst)
        # Every other SIMD copy is an explicit alternative, including
        # those referenced by other routines in the original image.
        for helper in record["simd_candidates"]:
            if helper != own[obj["helper"]]:
                changed, _ = place(a, obj, own | {obj["helper"]: helper})
                reject(exact, changed, dst)
    print("PASS 5034 single-byte changes, two-sided field shifts, truncations, shifted windows,")
    print("     126 swaps of helper or Location symbols and 20 wrong SIMD bindings")


def main():
    raw = BIN.read_bytes()
    assert sha(raw) == DIGEST
    print("node 115", DIGEST, "Capstone", cs.__version__, "pyelftools", elftools.__version__)
    obj = json.loads((D/"compiler.json").read_text(encoding="utf-8"))
    witnesses = json.loads((D/"witnesses.json").read_text(encoding="utf-8"))["witnesses"]
    trials = []
    for fill in (0xcc, 0):
        image, hidden = masked(raw, obj, fill)
        v = View(image, hidden)
        for addr, (off, n) in hidden.items():
            assert image[off:off+n] == bytes([fill])*n
            reject(v.read, addr, n)
            reject(v.read, addr-1, 2)
            reject(v.read, addr+n-1, 2)
        trials.append(predict(v, obj, witnesses))
    assert trials[0] == trials[1]
    code, frames, record = trials[0]
    print("withheld 2 functions and 2 frames,", sum(n for _, n in hidden.values()), "bytes, both fills agree")
    print("candidates", len(record["simd_candidates"]), "SIMD closures,",
          len(record["candidate_references"])-len(record["simd_candidates"]), "Locations")
    for a, q in record["helper_anchors"].items():
        print("unreferenced closure", hex(a), "preceding split's Location", hex(q))
    # Mutate two independent non-target witnesses in the already redacted
    # image before comparing any bytes of either target.
    bad = dict(v.slots)
    name = one(slot for slot, symbol in bad.items() if symbol == "bcmp")
    del v.slots[name]
    reject(predict, v, obj, witnesses)
    v.slots = bad
    changed = bytearray(image)
    site = 0x43cd290+0x2de
    changed[one(site+d for lo, hi, d in v.segs if lo <= site < hi)] ^= 1
    reject(predict, View(bytes(changed), hidden), obj, witnesses)
    print("PASS missing bcmp slot and changed disjoint LEA rejected")
    verify(raw, hidden, trials[0], obj)
    outputs = {"placed.bin": code, "data.bin": frames, "records.json": (json.dumps(record, indent=2)+"\n").encode()}
    assert sys.argv[1:] in ([], ["--record"])
    for name, value in outputs.items():
        if sys.argv[1:]:
            (D/name).write_bytes(value)
        else:
            exact(value, (D/name).read_bytes())
        print(name, sha(value), len(value))
    print("PASS 4874 code bytes, 160 unwind bytes, no comparison masks")


if __name__ == "__main__":
    main()
