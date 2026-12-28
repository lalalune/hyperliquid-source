"""RE-005 #3912. StrRead variant readers, unplaced object and ELF replay."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("comparison requires assertions")

P = Path(__file__).resolve().parent
shared = runpy.run_path("research/work-items/RE-005-i3912-json-action-readers/check.py")
R, I, U, frames, OBJ = (shared[k] for k in ("R", "image", "U", "frames", "OBJ"))
# Variant, field count, size, caller, E8, expected string slice.
CASES = {
    0x3f98550: ("VoteGlobalAction::EnableQuoteToken", 2, 2266, 0x4730610, 0x473153d, 0x647d9a8),
    0x3f9da00: ("CValidatorAction::Register", 3, 4130, 0x44b41f0, 0x44b432f, 0x647d838),
    0x3fa3970: ("VoteGlobalAction::ModifyNonCirculatingSupply", 3, 3805, 0x4730610, 0x4730e02, 0x647d9e8),
    0x3fb33e0: ("VoteGlobalAction::SetAqav2InterestEnabled", 2, 2266, 0x4730610, 0x4730aa6, 0x647d8c8),
    0x3f9f670: ("VoteGlobalAction::ModifyReferrer", 3, 3585, 0x4730610, 0x4730de4, 0x647da18),
}
REFERRER = 0x3f9f670
GOT = shared["GOT"]


def tag(a):
    name, count = CASES[a][:2]
    return f"struct variant {name} with {count} elements".encode().hex()


def readers(root):
    found = {}
    wanted = {tag(a): a for a in CASES}
    for n, b, ops in R.read_objects(root):
        if "serde_json..de..VariantAccess" not in n or "14struct_variant" not in n:
            continue
        hits = {wanted[v[0]] for _, (k, v) in ops if k == "strings" and v[0] in wanted}
        if hits:
            a, = hits
            assert a not in found
            found[a] = n, b, ops
    assert found.keys() == CASES.keys()
    return found


def collect(root):
    folder = root / "candidate"
    found = readers(folder)
    helpers, details, funcs = {}, {}, {}
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            for n, b, ops in R.read_object(path)[0]:
                funcs.setdefault(n, []).append((b, ops, path))

    def follow(name, dest):
        x, fields, _ = funcs[name][0]
        for y, other, _ in funcs[name][1:]:
            assert (x, fields) == (y, other), (name, R.digest(x), R.digest(y))
        helper = dict(symbol=R.short(name), body=x.hex(), fields=[r for r, _ in fields],
                      refs=[[k, R.short(v) if k == "symbol" else v] for _, (k, v) in fields])
        assert helpers.setdefault(hex(dest), helper) == helper

    negative = {}
    for mode in ("candidate", "required", "plain"):
        group = found if mode == "candidate" else readers(root / mode)
        negative[mode] = {hex(a): [len(b), R.digest(b)] for a, (_, b, _) in group.items()}
    miss = found.pop(REFERRER)
    for a, (n, b, ops) in found.items():
        (x, _, path), = funcs[n]
        (_, raw, _, cie, cfi, lsda), = [row for row in U.object_frames(OBJ.Object(path.read_bytes()), {len(b)})
                                       if row[0] == n]
        assert x == raw == b and lsda
        data = shared["data_refs"](folder, n, [q["offset"] for q, (k, _) in ops if k == "data"])
        for q, (k, v) in ops:
            off = q["offset"]
            dst = I.operand(a, off)
            if k == "data":
                slot = data[str(off)]
                if len(slot) == 2:
                    follow(slot[1], I.pointers[dst+24])
                    slot[1] = R.short(slot[1])
            elif k == "symbol" and q["kind"] in (2, 4) and v != "_Unwind_Resume":
                follow(v, dst)
            elif q["kind"] == 9 and dst == 0x64e08f8:
                follow(v, I.pointers[dst])
        details[hex(a)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), data=data)
    records, blob = R.records(I, {a: (row, "literals") for a, row in found.items()}, b"")
    doc = R.pack(records)
    doc.update(helpers=helpers, details=details, builds=negative, referrer=miss[1].hex())
    return doc, blob


def check_helper(dst, h):
    x = bytes.fromhex(h["body"])
    t = I.body(dst)
    status = "extent mismatch"
    if len(x) == len(t):
        m = R.compare(x, t, h["fields"])
        bad = [q["offset"] for q, ref in zip(h["fields"], h["refs"], strict=True)
               if R.refers(I, dst, q["offset"], ref) is False]
        assert m["relocation_qualified"] and not bad
        status = f"raw {m['raw_equal_bytes']} fixed misses {m['non_relocation_difference_offsets']} data misses {bad}"
    else:
        assert (len(x), len(t)) == {
            0x3ef1a90: (207, 102), 0x5c56b60: (1069, 619),
            0x3f3ee20: (779, 788), 0x4120320: (5731, 5809)
        }[dst]
    print("helper", hex(dst), h["symbol"], len(x), len(t), status, R.digest(x), R.digest(t))


def check_other_builds():
    # Separate placements in other packets do not replace any negative here.
    root = Path("research/work-items")
    for a, name, off in ((0x3ef1a90, "json-reader-error-copies-link", 1126),
                         (0x5c56b60, "serde-json-reserve-link", 1470)):
        raw = (root/("RE-002-node115-" + name)/"linked-code.bin").read_bytes()
        t = I.body(a)
        assert raw[off:off+len(t)] == t
        print("separate linked", hex(a), name, off, len(t), R.digest(t))

    p = root/"RE-010-alt-trading-state-json-decoders"
    a = 0x4120320
    r, = [w for w in json.loads((p/"census.json").read_text(encoding="utf-8"))["windows"] if w["start"] == a]
    x = (p/"bodies.bin").read_bytes()[r["offset"]:][:5809]
    assert R.digest(x) == r["body_sha256"] and r["end"] == a + len(x)
    fields = [dict(offset=q["offset"], kind=q["type"], width=4, addend=q["addend"])
              for q in r["relocations"]]
    m = R.compare(x, I.body(a), fields)
    assert m["relocation_qualified"] and m["raw_equal_bytes"] == 5306
    print("separate profile", hex(a), R.digest(x), len(fields), m["equal_non_relocation_bytes"])
    for site, expected in ((0x4120405, "c644242702"), (0x4120e90, "b810270000480f458424e0000000"),
                           (0x4120e9e, "0fb67424274080e601"), (0x412137a, "41bf10270000")):
        assert I.at(site, len(expected)//2).hex() == expected
        print("profile defaults", hex(site), expected)

    p = root/"RE-005-i3912-vote-drop-options"
    a, peer = 0x36ddf40, 0x3f3ee20
    r, = [w for w in R.unpack(json.loads((p/"comparison.json").read_text(encoding="utf-8"))) if w["start"] == a]
    x = (p/"bodies.bin").read_bytes()[r["source_offset"]:][:788]
    assert R.digest(x) == r["source_body_sha256"]
    m = R.compare(x, I.body(peer), r["relocations"])
    assert m["relocation_qualified"] and m["equal_non_relocation_bytes"] == 660
    print("separate vote drop", hex(peer), R.digest(x), m["raw_equal_bytes"])
    gaps = []
    for q, ref in zip(r["relocations"], r["refers"], strict=True):
        off = q["offset"]
        left, right = I.operand(a, off), I.operand(peer, off)
        if left == right:
            continue
        if ref[0] == "table":
            assert len(ref[1]) == 110 and R.refers(I, peer, off, ref)
            print("drop table", hex(left), hex(right), len(ref[1]))
            continue
        sizes = [len(I.body(d)) for d in (left, right)]
        print("drop edge", off, hex(left), hex(right), *sizes, ref[1])
        if sizes[0] != sizes[1]:
            gaps.append((off, left, right, sizes))
    assert gaps == [(251, 0x36df470, 0x3f40e10, [1077, 789])]


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA
    print("node #115", R.SHA, "object archive", R.digest(blob))
    rows = R.unpack(doc)
    assert {r["start"] for r in rows} == CASES.keys() - {REFERRER}
    totals = R.measure(I, rows, blob)
    assert totals["raw_equal"] == 11286 and totals["bytes"] == len(blob) == 12467
    print(totals)
    # Compare the same enum with the required bool and without the IO users.
    for addr, (_, _, length, *_) in CASES.items():
        builds = doc["builds"]
        candidate, required, plain = (builds[key][hex(addr)] for key in ("candidate", "required", "plain"))
        assert plain[0] != length
        if addr == 0x3f9da00:
            assert required[0] == 4248 and plain[0] == 3916
        else:
            assert candidate == required
    fixed = 0
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    with R.NODE.open("rb") as stream:
        elf = ELFFile(stream)
        for section, at, kind, name in [(".rela.dyn", 0x64df508, 6, "memcpy"),
                                        (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
            rel, = [r for r in elf.get_section_by_name(section).iter_relocations() if r["r_offset"] == at]
            assert rel["r_info_type"] == kind and elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == name
    assert I.at(0x63f0a50, 2) == b"\xff\x25" and I.operand(0x63f0a50, 2) == 0x64ee178
    # Map form. The marker 2 has its low bit clear when no bool was read.
    assert I.operand(0x3f9db80, 3) == 0x459698 and I.at(0x459698, 8) == b"unjailed"
    assert I.operand(0x3f9dd32, 1) == I.operand(0x3f9dfa4, 1) == 0x3fd2570
    for site, expected in (
        (0x3f9dae2, "c644240702"), (0x3f9db8d, "807c2407020f85230c0000"),
        (0x3f9dd45, "0fb68424e900000088442407"),
        (0x3f9e131, "0fb64c240780e101"), (0x3f9e1a9, "888c24a0010000")
    ):
        assert I.at(site, len(expected)//2).hex() == expected
        print("unjailed", hex(site), expected)
    seen, hashes = set(), set()
    for a, (name, count, size, caller, site, string) in CASES.items():
        t, fr = I.body(a), frames.get(a)
        assert fr["size"] == size == len(t)
        assert caller <= site <= I.ends[caller]-5 and I.at(site, 1) == b"\xe8" and I.operand(site, 1) == a
        assert I.ends[a] == a + size and I.ends.get(a+1) is None
        assert string in I.pointers and I.at(I.pointers[string], len(tag(a))//2).hex() == tag(a)
        assert int.from_bytes(I.at(string+8, 8), "little") == len(tag(a))//2
        print(name, hex(a), hex(I.ends[a]), "FDE", hex(fr["fde"]), "LSDA", hex(fr["lsda"]),
              "target", R.digest(t), "caller", hex(caller), hex(site), I.at(site, 5).hex(), "slice", hex(string))
        for mode, group in doc["builds"].items():
            print(" ", mode, *group[hex(a)])
        if a == REFERRER:
            x = bytes.fromhex(doc["referrer"])
            assert len(x) == 3587 and [len(x), R.digest(x)] == doc["builds"]["candidate"][hex(a)]
            print(" cleanup tails", x[-64:].hex(), t[-64:].hex())
            assert x[3545:3562].hex() == "48b8000000000000008048ffc848850424"
            assert t[3545:3560].hex() == "488b0424488d0445000000004885c0"
            for cap in (0, 1, 2, (1<<63)-1, 1<<63, (1<<63)+1, (1<<64)-1):
                assert (cap & ((1<<63)-1) == 0) == ((cap*2) % (1<<64) == 0)
            continue
        r, = [r for r in rows if r["start"] == a]
        b = blob[r["source_offset"]:][:size]
        assert [size, R.digest(b)] == doc["builds"]["candidate"][hex(a)]
        hashes.add(R.digest(b))
        detail = doc["details"][hex(a)]
        assert U.compare(fr, frames.read, *(bytes.fromhex(detail[k]) for k in ("cie", "cfi", "lsda"))) == 0
        fields = r["relocations"]
        m = R.compare(b, t, fields)
        assert m["relocation_qualified"]
        fixed += m["equal_non_relocation_bytes"]
        # Each masked field must be a real displacement or immediate on both sides.
        for code in (b, t):
            valid = set()
            end = 0
            for ins in decoder.disasm(code, 0):
                assert ins.address == end
                end += ins.size
                if ins.disp_size == 4:
                    valid.add(ins.address + ins.disp_offset)
                if ins.imm_size == 4:
                    valid.add(ins.address + ins.imm_offset)
            assert end == size and all(q["offset"] in valid for q in fields)
        print(" raw", m["raw_equal_bytes"], "fixed", m["equal_non_relocation_bytes"], "of", size,
              "kinds", dict(Counter(q["kind"] for q in fields)), "unwind OK")
        assert not R.compare(bytes([b[0]^1])+b[1:], t, fields)["relocation_qualified"]
        assert not R.compare(b, t, fields[1:])["relocation_qualified"]
        counts, slices = Counter(), 0
        for q, (k, v) in zip(fields, r["refers"], strict=True):
            off = q["offset"]
            dst = I.operand(a, off)
            assert q["width"] == 4 and b[off:off+4] == bytes(4)
            if a == 0x3f9da00 and off in (509, 651):
                assert q["addend"] == -1 and k == "bytes"
                assert bytes.fromhex(v) == {509: b"file", 651: b"tial_wei"}[off]
            else:
                assert q["addend"] == -4
            counts[k] += 1
            if k in ("strings", "bytes", "table"):
                assert q["kind"] == 2 and R.refers(I, a, off, (k, v))
                if dst == string:
                    assert v == [tag(a)]
                    slices += 1
                    assert not R.refers(I, a, off, ("strings", [tag(0x3fb33e0 if a == 0x3f98550 else 0x3f98550)]))
                continue
            if k == "data":
                assert q["kind"] == 2
                raw, v, *pos = detail["data"][str(off)]
                assert I.at(dst, len(raw)//2).hex() == raw
                if pos:
                    assert struct.unpack("<QQII", bytes.fromhex(raw)) == (0, len(v), *pos)
                    assert I.at(I.pointers[dst], len(v)) == v.encode()
                    print(" location", off, hex(dst), v, *pos)
                    continue
                assert len(raw) == 64 and "Expected$GT$3fmt" in v
                print(" vtable", off, hex(dst), hex(I.pointers[dst+24]))
                dst = I.pointers[dst+24]
            elif k == "symbol" and q["kind"] == 2:
                assert b[off-2:off] == b"\x8d\x05" and "3fmt" in v, (off,v,b[off-3:off].hex())
                print(" formatter", off, hex(dst), v)
            elif q["kind"] == 9:
                tok, dest = GOT[dst]
                assert k == "symbol" and tok in v and I.pointers.get(dst) == dest
                print(" GOT", off, hex(dst), tok, hex(dest) if dest else "import")
                if dst != 0x64e08f8:
                    continue
                dst = dest
            else:
                assert k == "symbol" and q["kind"] == 4 and b[off-1] == 0xe8, (q,k,v,b[off-4:off].hex())
                print(" call", off, hex(dst), v)
                if v == "_Unwind_Resume":
                    assert dst == 0x63f0a50
                    continue
            assert doc["helpers"][hex(dst)]["symbol"] == v
            seen.add(hex(dst))
        assert slices
        print(" operands", dict(counts))
    assert seen == doc["helpers"].keys() and len(hashes) == len(rows) == 4
    assert fixed == 11231 and len(seen) == 28
    print("non-relocation bytes", fixed, "helper destinations", len(seen))
    for address in sorted(seen):
        check_helper(int(address, 16), doc["helpers"][address])
    check_other_builds()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    js, binary = P/"comparison.json", P/"bodies.bin"
    if args.build:
        document, data = collect(args.build)
        check(document, data)
        text = json.dumps(document, separators=(",", ":")) + "\n"
        if args.write:
            js.write_text(text, encoding="utf-8")
            binary.write_bytes(data)
        else:
            assert text == js.read_text(encoding="utf-8") and data == binary.read_bytes()
    else:
        document = json.loads(js.read_text(encoding="utf-8"))
        check(document, binary.read_bytes())
    if args.register:
        R.REL = P.relative_to(R.ROOT).as_posix()
        assert R.REL == "research/work-items/RE-005-i3912-json-vote-register"
        R.PREFIX = "node115-aw-json-vote-register-"
        assert R.register(I, R.unpack(document)) == (4, 12467)
        pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
        for f in (js, binary):
            pins[R.REL + "/" + f.name] = R.digest(f.read_bytes())
        shared["base"]["replace_windows"](R.ROOT, {}, pins)
