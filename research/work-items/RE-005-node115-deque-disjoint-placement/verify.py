"""RE-005 #3907. Link a Rust section before opening the held-out bytes."""
import argparse
import json
from pathlib import Path
import struct

import capstone as cs
from capstone.x86_const import X86_REG_RIP
from elftools.elf.elffile import ELFFile

from rebuild import build, check, sha, HERE, PREVIOUS, WRITE

NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARENT = 0x2702730
START, SIZE, OFFSET = 0x24E8860, 536, 0x24E7860
FIELDS = [(45, 4), (348, 4), (376, 4), (526, 2), (532, 9)]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


class Barrier:
    """Expose only seek/tell and checked reads, including ELF metadata reads."""
    def __init__(self, stream):
        self._stream = stream
        self.seek, self.tell = stream.seek, stream.tell

    def read(self, n=-1):
        p = self.tell()
        if p < OFFSET + SIZE and (n < 0 or p+n > OFFSET):
            raise ValueError("held-out file interval")
        return self._stream.read(n)


class View:
    def __init__(self, stream):
        elf = ELFFile(stream)
        check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN", "ELF target")
        self.stream = stream
        self.loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.sections = {s.name: s for s in elf.iter_sections()}
        check(self.offset(START, SIZE, ".text") == OFFSET, "held-out mapping")
        self.frames, self.edges = {}, {}
        hdr = self.sections[".eh_frame_hdr"]
        self.base = hdr["sh_addr"]
        self.header = hdr.data()
        enc, delta, self.n = struct.unpack_from("<4siI", self.header)
        check(enc == bytes.fromhex("011b033b") and self.base+4+delta == self.sections[".eh_frame"]["sh_addr"]
              and 12+8*self.n == len(self.header), "unwind lookup encoding")
        rela = self.sections[".rela.dyn"].data()
        self.relative = {a: value for a, kind, value in struct.iter_unpack("<QQq", rela) if kind == 8}

    def offset(self, va, n, name):
        s = self.sections[name]
        check(s["sh_addr"] <= va and va+n <= s["sh_addr"]+s["sh_size"] and n > 0, name)
        pos, = [x["p_offset"]+va-x["p_vaddr"] for x in self.loads
                if x["p_vaddr"] <= va and va+n <= x["p_vaddr"]+x["p_filesz"]]
        check(pos == s["sh_offset"]+va-s["sh_addr"], "section/segment disagreement")
        return pos

    def read(self, va, n, name):
        self.stream.seek(self.offset(va, n, name))
        data = self.stream.read(n)
        check(len(data) == n, "short read")
        return data

    def frame(self, start, n=None, source=None):
        lo, hi = 0, self.n
        while lo < hi:
            mid = (lo+hi)//2
            pc, fde = struct.unpack_from("<ii", self.header, 12+8*mid)
            if self.base+pc < start:
                lo = mid+1
            elif self.base+pc > start:
                hi = mid
            else:
                break
        else:
            raise ValueError("missing unwind entry")
        fde += self.base
        length, back, delta, size = struct.unpack("<IIiI", self.read(fde, 16, ".eh_frame"))
        cie = fde+4-back
        cie_size, tag = struct.unpack("<II", self.read(cie, 8, ".eh_frame"))
        common = self.read(cie, 4+cie_size, ".eh_frame")
        desc = self.read(fde, 4+length, ".eh_frame")
        check(tag == 0 and (common[8:17] == bytes.fromhex("017a5200017810011b") or
              (common[8:19] == bytes.fromhex("017a504c5200017810079b") and common[23:25] == b"\x1b\x1b")),
              "expected pcrel sdata4 FDE")
        check(fde+8+delta == start and (n is None or n == size), "FDE extent")
        self.offset(start, size, ".text")
        if source:
            check(common.hex() == source["cie"] and desc[16] == 0
                  and desc[17:].hex() == source["program"] and size == source["fde_range"], "CIE/CFI")
        self.frames[hex(start)] = dict(fde=hex(fde), cie=hex(cie), size=size, file=hex(self.offset(start, size, ".text")))
        return size

    def body(self, va, size, source=None):
        self.frame(va, size, source)
        data = self.read(va, size, ".text")
        edges = decode(va, data)
        self.edges[hex(va)] = dict(sha256=sha(data), references=edges)
        return data, edges

    def location(self, va):
        data = self.read(va, 24, ".data.rel.ro")
        path = self.relative[va]
        length, line, column = struct.unpack("<QII", data[8:])
        check((length, line, column) == (37, 78, 9)
              and self.read(path, length, ".rodata") == WRITE.as_posix().encode(), "Location")
        return path


def decode(va, data):
    """All direct calls and RIP-relative addresses, in instruction order."""
    code = list(MD.disasm(data, va))
    starts = {i.address for i in code}
    check(sum(i.size for i in code) == len(data), "partial disassembly")
    result = []
    for i in code:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts, "branch")
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            check(i.bytes[0] == 0xe8 and i.imm_size == 4, "call form")
            k, dest, off = 4, i.operands[0].imm, i.imm_offset
        elif any(op.type == cs.CS_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
            check(i.disp_size == 4 and (i.bytes[:3] == b"\x48\x8d\x3d" or
                  i.bytes[:2] == b"\xff\x15"), "Location or GOT form")
            k = 2 if i.mnemonic == "lea" else 9
            dest, off = i.address+i.size+i.disp, i.disp_offset
        else:
            check(i.mnemonic != "call", "unexpected indirect call")
            continue
        check(off+4 == i.size, "field width")
        result.append(dict(site=hex(i.address), insn=i.bytes.hex(), offset=i.address-va+off,
                           kind=k, destination=dest))
    return result


def place(src, start, relocs, addresses):
    """S + A - P for local PLT32 calls, PC32 records and GOTPCREL slots."""
    forms = [(r["offset"], r["kind"]) for r in decode(start, src)]
    check(forms == [(r["offset"], r["kind"]) for r in relocs], "instruction fields")
    out = bytearray(src)
    for r, dest in zip(relocs, addresses, strict=True):
        off = r["offset"]
        check(r["addend"] == -4 and out[off:off+4] == bytes(4), "unplaced addend/field")
        struct.pack_into("<i", out, off, dest+r["addend"]-(start+off))
    check([x["destination"] for x in decode(start, out)] == addresses, "placed xrefs")
    return bytes(out)


def dests(edges, kinds):
    check([x["kind"] for x in edges] == kinds, "edge sequence")
    return [x["destination"] for x in edges]


def differences(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def source_input():
    rows = json.loads((HERE / "source.json").read_text())
    data = (PREVIOUS / "bodies.bin").read_bytes()
    check(set(rows[0]) == {"function", "bytes", "source_offset", "source_body_sha256", "relocations", "unwind"}
          and len(rows) == 3 and all(r.keys() == rows[0].keys() for r in rows), "source-only keys")
    check(sha(data) == "7b693a5ea776b8c0c9ca936ae07e44c78a41e19651e1b640d212fb15b06dd5bd", "probe bodies")
    sections = []
    for r in rows:
        start = r["source_offset"]
        body = data[start:start+r["bytes"]]
        check(sha(body) == r["source_body_sha256"], "unlinked hash")
        sections.append(body)
    check(sections[0] == (HERE / "unplaced.bin").read_bytes(), "preserved source")
    return rows, sections


def validate_relocs(rows):
    entry, limbs, length = rows
    rel = entry["relocations"]
    check([(r["offset"], r["kind"]) for r in rel] == FIELDS, "five relocation fields")
    a, b, c, loc, got = [r["symbol"] for r in rel]
    check(a == length["function"] and "18varint_u64_ordered" in a
          and b == c == limbs["function"] and "5LimbsyEN" in b
          and loc.startswith("anon.") and got.endswith("24panic_const_add_overflow")
          and all(r["symbol"] == a for r in limbs["relocations"])
          and [r["symbol"] for r in length["relocations"]] == [loc, got], "symbol roles")
    return rel


def resolve(view, rows, bodies, witness):
    entry, limb, ordered = rows
    rel = validate_relocs(rows)
    view.frame(START, SIZE, entry["unwind"])
    _, parent = view.body(PARENT, 205)
    tree1, first, tree2, second, location, slot = dests(parent, [4, 4, 4, 4, 2, 9])
    check(second == START and len({first, tree1, tree2, second}) == 4, "two distinct dispatch pairs")
    other, edges = view.body(first, 530)
    placements = dests(edges, [4, 4, 4, 2, 9])
    length, words, again, record, got = placements
    check(words == again != length and (record, got) == (location, slot), "sibling and caller")
    for tree in (tree1, tree2):
        _, calls = view.body(tree, 900)
        addrs = dests(calls, [4, 4, 4, 2, 9, 2, 9])
        check(addrs[:3]+addrs[-2:] == placements and addrs[3:5] != placements[-2:], "tree agreement")
    for profile, pair in witness.items():
        f, s = pair["measure_first"], pair["measure_second"]
        check([r["symbol"] for r in f["relocations"]] == [r["symbol"] for r in s["relocations"]]
              and f["object"] == s["object"], "wrapper symbol agreement")
        check([(r["offset"], r["kind"], r["addend"]) for r in s["relocations"]] ==
              [(r["offset"], r["kind"], r["addend"]) for r in rel], "probe shape")
        expected = [] if profile == "default" else list(range(407, 416))
        first_link = place(bytes.fromhex(f["body"]), first, f["relocations"], placements)
        check(differences(first_link, other) == expected, "first loop control")
    check(bytes.fromhex(witness["sink"]["measure_second"]["body"]) == bodies[0], "independent Rust")
    word_body, word_calls = view.body(words, 151, limb["unwind"])
    check(dests(word_calls, [4]*4) == [length]*4 and
          place(bodies[1], words, limb["relocations"], [length]*4) == word_body, "limbs -> length")
    length_body, size_edges = view.body(length, 155, ordered["unwind"])
    alternate, same_slot = dests(size_edges, [2, 9])
    check(place(bodies[2], length, ordered["relocations"], [alternate, slot]) == length_body
          and same_slot == slot and alternate != location, "ordered u64 and distinct Location")
    path = view.location(location)
    check(view.location(alternate) == path, "duplicate Location data")
    view.offset(slot, 8, ".got")
    panic = view.relative[slot]
    _, panic_edges = view.body(panic, 25)
    message, fmt = dests(panic_edges, [2, 9])
    check(view.read(message, 28, ".rodata") == b"attempt to add with overflow", "panic message")
    view.offset(fmt, 8, ".got")
    view.frame(view.relative[fmt])
    linked = place(bodies[0], START, rel, placements)
    evidence = dict(frames=view.frames, outside=view.edges, path=hex(path), got=hex(slot),
                    overflow=hex(panic), format=hex(view.relative[fmt]), alternate=hex(alternate),
                    fields=decode(START, linked), sealed_sha256=sha(linked))
    return linked, evidence, placements, alternate


def reject(action, expected):
    try:
        action()
    except ValueError as e:
        check(str(e) == expected, f"unexpected control failure: {e}")
    else:
        raise ValueError(f"missed control: {expected}")


def outside_controls(view, rows, bodies, witness, addresses):
    # Corrupt independent sources while the measured interval is still inaccessible.
    reject(lambda: view.frame(START, SIZE-1), "FDE extent")
    bad_cfi = dict(rows[0]["unwind"], program="")
    reject(lambda: view.frame(START, SIZE, bad_cfi), "CIE/CFI")
    location, slot = addresses[-2:]
    for va, replacement, message in ((location, view.relative[location]+1, "Location"),
                                      (slot, PARENT, "FDE extent")):
        original = view.relative[va]
        view.relative[va] = replacement
        reject(lambda: resolve(view, rows, bodies, witness), message)
        view.relative[va] = original
    # A different but still well-formed call target in one of the two trees.
    tree = view.edges[hex(PARENT)]["references"][0]["destination"]
    original = view.read

    def changed(va, n, name):
        data = original(va, n, name)
        if va == tree and name == ".text":
            field = view.edges[hex(tree)]["references"][0]["offset"]
            return data[:field]+bytes([data[field] ^ 1])+data[field+1:]
        return data

    view.read = changed
    reject(lambda: resolve(view, rows, bodies, witness), "tree agreement")
    view.read = original


def replay(witness):
    rows, bodies = source_input()
    source, rel = bodies[0], rows[0]["relocations"]
    with NODE.open("rb", buffering=0) as f:
        barrier = Barrier(f)
        for pos, n in ((OFFSET-1, 2), (OFFSET+SIZE-1, 2), (OFFSET, 1), (OFFSET-1, -1)):
            barrier.seek(pos)
            reject(lambda: barrier.read(n), "held-out file interval")
        barrier.seek(0)
        view = View(barrier)
        reject(lambda: view.read(START, SIZE, ".text"), "held-out file interval")
        linked, proof, addresses, duplicate = resolve(view, rows, bodies, witness)
        barrier.seek(0)
        outside_controls(View(barrier), rows, bodies, witness, addresses)
        print("Rejected changed FDE, CFI, Location pointer, GOT target and tree xref under the read barrier")
        print("Sealed before reveal", sha(linked), "placements", *map(hex, addresses))
        # The resolver has returned immutable bytes. Only now read the #115 body
        # and the older report which contains observed displacements.
        f.seek(0)
        raw = f.read()
    check(sha(raw) == DIGEST, "node #115 digest")
    target = raw[OFFSET:OFFSET+SIZE]
    del raw
    old = (PREVIOUS / "records.json").read_bytes()
    check(sha(old) == "3c3e482163fb94a45854d7249942776a030d7730c9498ad2d88488073723983e", "prior metadata")
    original = json.loads(old)["records"]
    check([{k: r[k] for k in row} for row, r in zip(rows, original, strict=True)] == rows,
          "prior source-only projection")
    check(linked == target and decode(START, target) == proof["fields"], "full raw comparison")
    diff = differences(source, target)
    fields = {off+j for off, _ in FIELDS for j in range(4)}
    check(len(diff) == 17 and set(diff) <= fields, "unlinked comparison")
    print("Before", SIZE-len(diff), "/", SIZE, "outside relocations", SIZE-len(fields), "/", SIZE-len(fields))
    print("Unlinked differences", diff)
    print("After", SIZE, "/", SIZE, "no masks, differences", differences(linked, target))
    # All five valid instruction forms survive a displacement change. Require
    # full bytes even when a different argument would be semantically valid.
    for i, (off, _) in enumerate(FIELDS):
        wrong = addresses.copy()
        wrong[i] = duplicate if i == 3 else addresses[i]+1
        check(place(source, START, rel, wrong) != target, "bad placement escaped")
        forged = [dict(r) for r in rel]
        forged[i]["addend"] = -3
        reject(lambda: place(source, START, forged, addresses), "unplaced addend/field")
        bad = bytearray(source)
        bad[off] = 1
        reject(lambda: place(bad, START, rel, addresses), "unplaced addend/field")
    wrong = [dict(r) for r in rel]
    wrong[0]["symbol"] = rel[1]["symbol"]
    reject(lambda: validate_relocs([dict(rows[0], relocations=wrong)]+rows[1:]), "symbol roles")
    reject(lambda: place(source, START, rel[:-1], addresses[:-1]), "instruction fields")
    alt = bytes.fromhex(witness["default"]["measure_second"]["body"])
    losing = differences(place(alt, START, rel, addresses), target)
    check(losing == list(range(408, 417)), "same-extent compiler control")
    for i in range(SIZE):
        bad = bytearray(target)
        bad[i] ^= 1
        check(bad != linked, "target corruption escaped")
    print("Rejected 5 held-out reads, 5 wrong placements (including", hex(duplicate)+"),",
          "5 addends, 5 occupied fields, symbol substitution, missing field and 536 byte flips")
    print("Losing profiles after placement: first +sink offsets 407..415, second default", losing)
    return linked, dict(target_sha256=DIGEST, start=START, end=START+SIZE, source_sha256=sha(source),
                        target_body_sha256=sha(target), raw_difference_offsets=diff,
                        unplaced_equal=SIZE-len(diff), placed_equal=SIZE, placed_difference_offsets=[],
                        control_default_second=losing, control_sink_first=list(range(407, 416)), **proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="check two clean source-only Rust builds")
    parser.add_argument("--emit", type=Path, help="write results to a fresh directory")
    opts = parser.parse_args()
    print("RE-005 #3907 node #115", DIGEST)
    witness = json.loads((HERE / "compiler.json").read_text())
    if opts.rebuild:
        check(build() == witness == build(), "two independent object extractions")
        print("Two clean Rust 1.95.0 x86_64-unknown-linux-gnu object extractions match compiler.json")
    linked, result = replay(witness)
    outputs = {"linked.bin": linked, "comparison.json": (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()}
    if opts.emit:
        opts.emit.mkdir()
    for name, data in outputs.items():
        if opts.emit:
            (opts.emit / name).write_bytes(data)
        else:
            check((HERE / name).read_bytes() == data, "stored result: " + name)
        print(name, len(data), sha(data))


if __name__ == "__main__":
    main()
