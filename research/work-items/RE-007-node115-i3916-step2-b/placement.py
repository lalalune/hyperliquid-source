"""MIT. Place the original rustc fold without reading that routine's operands."""
import bisect
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from verify import END, ID, P, SHA, VA, check, place, read_location, sha, uc


def select(image):
    check(image.body(VA, END-VA) == bytes(END-VA), "fold must be withheld")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    starts = sorted(image.fdes)

    def lookup(pc):
        start = starts[bisect.bisect_right(starts, pc)-1]
        end = image.fdes[start]["end"]
        check((end <= VA or END <= start) and start <= pc < end, "disjoint FDE")
        for ins in md.disasm(image.body(start, end-start), start):
            if ins.address == pc:
                return start, ins
            if ins.address > pc:
                break
        raise ValueError(f"not an instruction at {pc:#x}")

    def donor(start):
        check(image.fdes[start]["end"] == start+1446, "funding collector extent")
        result = {}
        for p, delta in [(0x159, 0x1fc), (0x1a5, 0x255), (0x226, 0x509),
                         (0x235, 0x518), (0x27b, 0x55e), (0x283, 0x567)]:
            entry, ins = lookup(start+delta)
            check(entry == start and ins.mnemonic == "call", "funding collector call")
            if p == 0x283:
                check(ins.size == 5 and ins.bytes[0] == 0xe8, "PLT call")
                dest = ins.operands[0].imm
            else:
                check(ins.size == 6 and ins.bytes[:2] == b"\xff\x15", "GOT call")
                dest = ins.address + ins.size + ins.disp
                check(dest in image.slots, "missing GOT binding")
            result[p] = dest
            print(f"donor {start:#x} call {ins.address:#x} -> {dest:#x} for +{p:#x}")
        return result

    fields = donor(0x5b34d90)
    check(fields == donor(0x5b39440), "funding collector disagreement")

    # Match all relocated Location records, then scan outside the withheld
    # body for ordinary x86-64 LEA r64,[RIP+disp32] references to those slots.
    relro = image.secs[".data.rel.ro"]
    slots = {}
    specs = [["l1/src/books.rs", 14, 16],
             ["l1/src/clearinghouse/oracle/oracle.rs", 438, 18]]
    dyn = image.secs[".rela.dyn"]
    rela = image.data[dyn["offset"]:dyn["offset"]+dyn["size"]]
    for va, kind, _ in struct.iter_unpack("<QQq", rela):
        if kind != 8:
            continue
        off = va - relro["address"]
        if 0 <= off <= relro["size"]-24:
            at = relro["offset"]+off+8
            n, line, col = struct.unpack_from("<QII", image.data, at)
            for k, (name, lno, column) in enumerate(specs):
                if (n, line, col) == (len(name), lno, column) and read_location(image, va) == specs[k]:
                    slots[va] = k
    refs = {va: [] for va in slots}
    s = image.secs[".text"]
    lea = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    for m in lea.finditer(image.data, s["offset"], s["offset"]+s["size"]-4):
        pc = m.start() - s["offset"] + s["address"]
        dest = pc + 7 + struct.unpack_from("<i", image.data, m.start()+3)[0]
        if dest in refs and (pc+7 <= VA or pc >= END):
            refs[dest].append(pc)
    books = {s: refs[s] for s, k in slots.items() if k == 0}
    oracle = {s: refs[s] for s, k in slots.items() if k == 1}
    check(len(books) == 3 and len(oracle) == 11, "diagnostic multiplicities")

    def confirm(slot, pc):
        start, ins = lookup(pc)
        check(ins.mnemonic == "lea" and ins.size == 7 and
              pc + ins.size + ins.disp == slot, "Location LEA")
        print(f"Location {slot:#x} witness {pc:#x} FDE {start:#x}")
        return slot

    hits = [(pc, s) for s, sites in books.items() for pc in sites]
    left, right = max(t for t in hits if t[0] < VA), min(t for t in hits if t[0] >= END)
    fields[0x220] = confirm(left[1], left[0])
    check(fields[0x220] == confirm(right[1], right[0]), "book bracketing disagreement")
    for slot, sites in sorted(oracle.items()):
        if sites:
            confirm(slot, sites[0])
    # Conditional assumption: all retained oracle.rs sites are referenced,
    # and at least one otherwise unreferenced copy belongs to this fold.
    fields[0x22f], = [slot for slot, sites in oracle.items() if not sites]
    oracle_hits = [(pc, s) for s, sites in oracle.items() for pc in sites]
    lower = max(t for t in oracle_hits if t[0] < VA)[1]
    upper = min(t for t in oracle_hits if t[0] >= END)[1]
    check([s for s in oracle if lower < s < upper] == [fields[0x22f]],
          "oracle bracketing disagreement")
    print(f"oracle Location without an outside LEA {fields[0x22f]:#x}")
    return fields, books, oracle


def main():
    node = Path(uc.TARGET)
    data = bytearray(node.read_bytes())
    check(sha(data) == SHA, "node #115")
    print("Linux x86-64 node #115", SHA)
    text = next(s for s in uc.sections(data) if s["name"] == ".text")
    at = VA - text["address"] + text["offset"]
    data[at:at+END-VA] = bytes(END-VA)
    image = uc.Image(data, uc.TARGET_NAMES)
    check(image.fdes[VA]["end"] == END, "fold extent")
    fields, books, oracle = select(image)
    raw = (P.parent/"RE-007-risk-mark-115/bodies.bin").read_bytes()[:END-VA]
    check(sha(raw) == "a5ff5de1519cd14309e94f98ec91c6b5459b909cc8afcf270ab38993609ed9e1",
          "unplaced Rust fold")
    rows = [dict(offset=k, addend=-4, destination=v) for k, v in sorted(fields.items())]
    placed = place(raw, rows)
    print("predicted", len(placed), sha(placed))

    # Only now consult the held-out fold or any earlier comparisons.
    with node.open("rb") as stream:
        stream.seek(at)
        target = stream.read(END-VA)
    actual, = json.loads((P/"records.json").read_text())["records"]
    check(placed == target and raw.hex() == actual["source_hex"], "body comparison")
    for r, f in zip(rows, actual["relocations"], strict=True):
        check(all(f[k] == v for k, v in r.items()) and f["width"] == 4, "compiler RELA")
        off = r["offset"]
        for dest in (books if off == 0x220 else oracle if off == 0x22f else [r["destination"]+8]):
            if dest != r["destination"]:
                wrong = [dict(x, destination=dest) if x is r else x for x in rows]
                check(place(raw, wrong) != target, "wrong binding accepted")
    print("rejected 6 shifted calls, 2 other book slots and 10 other oracle slots")
    prior = (P/"prior.json").read_bytes()
    check(sha(prior) == "18ff38870d02032430ef1c7c926563982b8508139744ce7bc9be7300943a8280",
          "prior registry snapshot")
    old = json.loads(prior)
    check(old["id"] == ID and old["source"]["body_sha256"] == sha(raw), "prior fold")
    row = dict(old, prior_candidate=old, evidence=str(P/"records.json"), relocations=None,
               source=dict(old["source"], path=str(P/"placed.bin"), body_sha256=sha(placed)),
               source_kind="Rust 1.95.0 Rayon fold placed from disjoint callers and Location references")
    candidate = (json.dumps(dict(schema_version=1, windows=[row]), indent=2, sort_keys=True)+"\n").encode()
    for name, output in [("placed.bin", placed), ("placed-candidates.json", candidate)]:
        if sys.argv[1:] == ["--write"]:
            (P/name).write_bytes(output)
        check((P/name).read_bytes() == output, name)
        print(name, sha(output))
    print("647/647 placed bytes, no mask, one existing fold")


if __name__ == "__main__":
    main()
