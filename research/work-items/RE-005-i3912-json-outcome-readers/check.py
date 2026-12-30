"""RE-005 #3912. Verify the ten StrRead bodies and immediate edges against #115."""
import argparse
import json
import runpy
import struct
from collections import Counter, defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("run with assertions enabled")

P = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-005-i3912-json-action-readers/check.py")
R, I, U, frames, OBJ, GOT = (base[k] for k in ("R", "image", "U", "frames", "OBJ", "GOT"))
ROOT = 0x44bd910
# Full length, parent function, E8, slice, expectation string between 'struct ' and ' with', arity.
CASES = {
    0x3fa8010: (2742, ROOT, 0x44bde22, 0x647dac8, "variant OutcomeDeployOperation::ChangeQuestionDescription", 2),
    0x3faff10: (3341, ROOT, 0x44bdb12, 0x647dae8, "variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcomeFromTemplate", 2),
    0x3fb1d70: (3546, ROOT, 0x44bddea, 0x647daf8, "variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome", 2),
    0x3fb45e0: (2753, ROOT, 0x44bdb3d, 0x647db08, "variant OutcomeDeployOperation::ChangeOutcomeDescription", 2),
    0x40b3d90: (7568, ROOT, 0x44bdce9, 0x647d3a0, "RegisterTemplateArgs", 4),
    0x40f74a0: (5177, ROOT, 0x44bdb9e, 0x647d490, "UnvalidatedTemplateInstance", 3),
    0x40fa5e0: (3661, 0x3faff10, 0x3fb02e9, 0x647d600, "UnvalidatedNamedOutcomeTemplateInstance", 2),
    0x4108680: (3443, 0x3fae5e0, 0x3fae8a6, 0x647d570, "UnvalidatedReferenceOracleConfigChange", 5),
    0x41105e0: (5344, ROOT, 0x44bdc6d, 0x647d330, "SettleQuestionArgs", 3),
    0x411bc80: (6717, ROOT, 0x44bdc1a, 0x647d320, "SettleOutcomeArgs", 5),
}


def label(a):
    *_, name, count = CASES[a]
    return f"struct {name} with {count} elements".encode()


def collect(folder):
    symbols = defaultdict(list)
    found = {}
    wanted = {label(a).hex(): a for a in CASES}
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for name, body, ops in R.read_object(path)[0]:
            symbols[name].append((body, ops, path))
    for name, body, ops in R.read_objects(folder):
        if "serde_json..de.." not in name:
            continue
        hits = {wanted[v[0]] for _, (k, v) in ops if k == "strings" and v[0] in wanted}
        if hits:
            a, = hits
            assert a not in found
            found[a] = (name, body, ops)
    assert found.keys() == CASES.keys()
    records, blob = R.records(I, {a: (row, "literals") for a, row in found.items()}, b"")
    doc = R.pack(records)
    helpers, metadata = {}, {}

    def follow(dst, name):
        options = symbols[name]
        if dst == 0x3f40e10:
            # Local symbols have identical manglings across three CGUs.
            from elftools.elf.elffile import ELFFile
            with path.open("rb") as stream:
                sym, = ELFFile(stream).get_section_by_name(".symtab").get_symbol_by_name(name)
                assert sym["st_info"]["bind"] == "STB_LOCAL" and sym["st_shndx"] != "SHN_UNDEF"
            assert sorted(len(b) for b, _, _ in options) == [789, 1061, 1189]
            options = [entry for entry in options if entry[2] == path]
        b, ops, _ = options[0]
        assert all((b, ops) == (x, f) for x, f, _ in options), name
        entry = dict(name=R.short(name), body=b.hex(), fields=[q for q, _ in ops],
                     refs=[[k, R.short(v) if k == "symbol" else v] for _, (k, v) in ops])
        assert helpers.setdefault(hex(dst), entry) == entry

    for a, (name, body, ops) in sorted(found.items()):
        (_, _, path), = symbols[name]
        (_, raw, _, cie, cfi, lsda), = [f for f in U.object_frames(OBJ.Object(path.read_bytes()), {len(body)})
                                       if f[0] == name]
        assert body == raw and lsda
        data = base["data_refs"](folder, name, [q["offset"] for q, (k, _) in ops if k == "data"])
        metadata[hex(a)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), data=data)
        for q, (k, v) in ops:
            off = q["offset"]
            dst = I.operand(a, off)
            if k == "data":
                slot = data[str(off)]
                if len(slot) == 2:
                    follow(I.pointers[dst+24], slot[1])
                    slot[1] = R.short(slot[1])
            elif k == "symbol" and q["kind"] in (2, 4) and v != "_Unwind_Resume":
                follow(dst, v)
            elif q["kind"] == 9 and dst in (0x64e08f8, 0x64e0900):
                follow(I.pointers[dst], v)
    return dict(doc, helpers=helpers, metadata=metadata), blob


def edge(caller, site, dest):
    assert caller <= site <= I.ends[caller] - 5
    assert I.at(site, 1) == b"\xe8" and I.operand(site, 1) == dest
    print("edge", hex(caller), hex(site), I.at(site, 5).hex(), hex(dest))


def operands(dis, code):
    fields = set()
    end = 0
    for ins in dis.disasm(code, 0):
        assert end == ins.address
        end += ins.size
        if ins.imm_size == 4:
            fields.add(ins.address + ins.imm_offset)
        # Capstone 5.0.7 reports disp_size 2 for 66 0f 74 /r. A RIP
        # operand with mod=00,r/m=101 ends in a disp32 on both sides.
        if (ins.bytes[:3] == bytes.fromhex("660f74") and ins.size == 8
                and ins.bytes[3] & 0xc7 == 5 and ins.disp_offset == 4):
            assert struct.unpack_from("<i", ins.bytes, 4)[0] == ins.disp
            fields.add(ins.address + 4)
        if ins.disp_size == 4:
            fields.add(ins.address + ins.disp_offset)
    assert end == len(code)
    return fields


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA
    rows = R.unpack(doc)
    assert [r["start"] for r in rows] == sorted(CASES)
    assert len(set(r["source_body_sha256"] for r in rows)) == len(CASES)
    print("node #115", R.SHA, "archive", R.digest(blob))
    totals = R.measure(I, rows, blob)
    assert totals["raw_equal"] == 40759 and totals["bytes"] == len(blob) == 44292
    print(totals)
    edge(0x3f937b0, 0x3f93bae, 0x40f74a0)
    edge(0x3f937b0, 0x3f93d50, 0x40f74a0)
    edge(0x3faff10, 0x3fb061a, 0x40fa5e0)
    edge(0x4730610, 0x4730936, ROOT)
    edge(0x4730610, 0x4731e34, 0x3fae5e0)
    edge(0x3fae5e0, 0x3faeb1d, 0x4108680)
    dis = Cs(CS_ARCH_X86, CS_MODE_64)
    dis.detail = True
    seen, fixed = set(), 0
    for r in rows:
        a = r["start"]
        size, caller, site, string, name, _ = CASES[a]
        t, fr = I.body(a), frames.get(a)
        assert size == len(t) == fr["size"]
        edge(caller, site, a)
        meta = doc["metadata"][hex(a)]
        assert U.compare(fr, frames.read, *(bytes.fromhex(meta[k]) for k in ("cie", "cfi", "lsda"))) == 0
        b = blob[r["source_offset"]:][:size]
        fields = r["relocations"]
        m = R.compare(b, t, fields)
        assert m["relocation_qualified"]
        fixed += m["equal_non_relocation_bytes"]
        print(name, hex(a), hex(a+size), "FDE", hex(fr["fde"]), "LSDA", hex(fr["lsda"]),
              R.digest(t), R.digest(b), "raw", m["raw_equal_bytes"], "fixed", m["equal_non_relocation_bytes"],
              "relocations", dict(Counter(q["kind"] for q in fields)))
        assert not R.compare(bytes([b[0]^1])+b[1:], t, fields)["relocation_qualified"]
        assert not R.compare(b, t, fields[1:])["relocation_qualified"]
        valid = operands(dis, b) & operands(dis, t)
        hits = 0
        for q, (k, v) in zip(fields, r["refers"], strict=True):
            off, kind = q["offset"], q["kind"]
            assert off in valid and q["width"] == 4 and q["addend"] == -4 and b[off:off+4] == bytes(4), (hex(a), q, off in valid, b[off:off+4].hex())
            dst = I.operand(a, off)
            if k in ("strings", "bytes", "table"):
                assert kind == 2 and R.refers(I, a, off, (k, v))
                if dst == string:
                    hits += 1
                    assert v == [label(a).hex()]
                    wrong = label(0x41105e0 if a != 0x41105e0 else 0x411bc80)
                    assert not R.refers(I, a, off, ("strings", [wrong.hex()]))
                print(k, off, hex(dst), len(v))
                continue
            if k == "data":
                raw, v, *pos = meta["data"][str(off)]
                assert kind == 2 and I.at(dst, len(raw)//2).hex() == raw
                if pos:
                    assert struct.unpack("<QQII", bytes.fromhex(raw)) == (0, len(v), *pos)
                    assert I.at(I.pointers[dst], len(v)) == v.encode()
                    print("location", off, hex(dst), v, *pos)
                    continue
                assert len(raw) == 64 and "3fmt" in v
                print("vtable", off, hex(dst), hex(I.pointers[dst+24]))
                dst = I.pointers[dst+24]
            elif kind == 9:
                token, dest = GOT[dst]
                assert k == "symbol" and token in v and I.pointers.get(dst) == dest
                print("GOT", off, hex(dst), token, hex(dest) if dest else "import")
                if dst not in (0x64e08f8, 0x64e0900):
                    continue
                dst = dest
            else:
                assert k == "symbol"
                assert (kind == 2 and "3fmt" in v) or (kind == 4 and b[off-1] == 0xe8)
                print("symbol", off, hex(dst), v)
                if v == "_Unwind_Resume":
                    assert dst == 0x63f0a50
                    continue
            assert doc["helpers"][hex(dst)]["name"] == v
            seen.add(hex(dst))
        print("expectation", hex(string), label(a).decode(), hits)
        assert hits
    assert len(seen) == 60 and fixed == 40580
    assert seen == doc["helpers"].keys()
    child, = [r for r in rows if r["start"] == 0x40fa5e0]
    body = blob[child["source_offset"]:][:3661]
    helper = doc["helpers"]["0x40fa5e0"]
    assert body.hex() == helper["body"] and child["relocations"] == helper["fields"]
    assert child["symbol"] == helper["name"]
    misses = {}
    for addr in sorted(seen):
        h = doc["helpers"][addr]
        dst = int(addr, 16)
        x, t = bytes.fromhex(h["body"]), I.body(dst)
        print("helper", addr, h["name"], len(x), len(t), R.digest(x), R.digest(t))
        if len(x) != len(t):
            misses[dst] = (len(x), len(t))
            continue
        m = R.compare(x, t, h["fields"])
        print(" raw", m["raw_equal_bytes"], "fixed", m["equal_non_relocation_bytes"],
              "first differences", m["non_relocation_difference_offsets"][:8])
        if not m["relocation_qualified"]:
            misses[dst] = (len(x), len(t))
            continue
        for q, ref in zip(h["fields"], h["refs"], strict=True):
            assert R.refers(I, dst, q["offset"], ref) is not False
    print("misses", {hex(k):v for k,v in misses.items()})
    assert misses == {0x3c939b0: (1686, 1803), 0x3ef1a90: (207, 102), 0x5c56b60: (1069, 619), 0x3c8fa20: (1668, 1801),
                      0x3904070: (938, 938), 0x4516c50: (335, 354)}
    print("fixed", fixed, "helpers qualified", len(seen)-len(misses), "of", len(seen))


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
        assert R.REL == "research/work-items/RE-005-i3912-json-outcome-readers"
        R.PREFIX = "node115-aw-json-outcome-readers-"
        assert R.register(I, R.unpack(document)) == (10, 44292)
        pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
        for f in (js, binary):
            pins[R.REL + "/" + f.name] = R.digest(f.read_bytes())
        base["base"]["replace_windows"](R.ROOT, {}, pins)
