"""RE-005 #3912. VoteGlobalAction one-character dispatch and L1Map row."""
import argparse
import json
import runpy
import struct
from collections import defaultdict
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")
P = Path(__file__).resolve().parent
shared = runpy.run_path("research/work-items/RE-005-i3912-json-outcome-readers/check.py")
R, I, U, frames, OBJ, GOT, edge = (shared[k] for k in ("R", "I", "U", "frames", "OBJ", "GOT", "edge"))
SEED, VISIT = 0x3f4eca0, 0x3792a90


def expect(site, raw):
    assert I.at(site, len(raw)//2).hex() == raw
    print(hex(site), raw)


def slot(base, i):
    rel = I.at(base + 4*i, 4)
    to = base + struct.unpack("<i", rel)[0]
    print("slot", hex(base), i, rel.hex(), hex(to))
    return to


def route():
    edge(0x4730610, 0x47306f8, 0x3f7d580)
    edge(0x3f7d580, 0x3f7d62f, 0x468f3a0)
    # Byte keys are indexed by unsigned byte minus 'A'.
    expect(0x468f3b3, "4883fa010f85fd0300000fb60e83c1bf83f9390f87ee030000")
    expect(0x468f3cc, "488d3df15e14fc48630c8f4801f9ffe1")
    assert I.operand(0x468f3cc, 3) == 0x7d52c4
    expect(0x3f7d62a, "488d7c2418")
    expect(0x3f7d634, "807c241801")
    expect(0x3f7d64c, "0fb64c2419")
    expect(0x3f7d69b, "4883ff3a7537")
    expect(0x3f7d6aa, "880b4c897308")
    expect(0x47306fd, "0fb68424e8010000488bb424f001000083f872757a")
    expect(0x473078c, "89c0488d0d8b930afc486304814801c8ffe0")
    assert I.operand(0x473078e, 3) == 0x7d9b20
    for key, tag, branch, call, reader, site, visitor, seed_site, seed, width_site, width, string, boolean in (
        ("r", 16, 0x468f8d2, 0x4730edc, 0x3c98ef0, 0x3c98fe1, VISIT, 0x3792b29,
         SEED, 0x3f4edd5, "48c744246820000000", 0x3f4ede3, 0x3f4eeef),
        ("s", 17, 0x468f9fb, 0x47313fa, 0x3cac810, 0x3cac901, 0x3774c40, 0x3774cd5,
         0x3f65bc0, 0x3f65cfa, "48c744241814000000", 0x3f65d08, 0x3f65e18),
    ):
        assert slot(0x7d52c4, ord(key)-65) == branch
        expect(branch, f"c64001{tag:02x}31c98808c3")
        assert slot(0x7d9b20, tag) == call-5
        expect(call-5, "488d7c2408")
        edge(0x4730610, call, reader)
        edge(reader, site, visitor)
        edge(visitor, seed_site, seed)
        expect(width_site, width)
        edge(seed, string, 0x3fd1e90)
        edge(seed, boolean, 0x3fd2570)


def collect(folder):
    funcs = defaultdict(list)
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            for name, b, ops in R.read_object(path)[0]:
                funcs[name].append((b, ops, path))
    objects = R.read_objects(folder)
    seed, = [row for row in objects if "next_element_seed" in row[0] and len(row[1]) == 1034]
    visit, = [row for row in objects if "Rows" in row[0] and any(v == seed[0] for _, (_, v) in row[2])]
    assert len(visit[1]) == 486
    records, blob = R.records(I, {SEED: (seed, "code"), VISIT: (visit, "support")}, b"")
    doc = R.pack(records)
    meta, helpers = {}, {}
    for addr, (name, body, ops) in ((SEED, seed), (VISIT, visit)):
        (_, _, path), = funcs[name]
        (_, raw, _, cie, cfi, lsda), = [f for f in U.object_frames(OBJ.Object(path.read_bytes()), {len(body)})
                                       if f[0] == name]
        assert body == raw and lsda
        meta[hex(addr)] = [cie.hex(), cfi.hex(), lsda.hex()]
    data = shared["base"]["data_refs"](folder, seed[0], [q["offset"] for q, (k, _) in seed[2] if k == "data"])
    for q, (k, v) in seed[2]:
        off = q["offset"]
        dst = I.operand(SEED, off)
        if k == "data" and len(data[str(off)]) == 2:
            dst = I.pointers[dst+24]
            v = data[str(off)][1]
            data[str(off)][1] = R.short(v)
        elif q["kind"] != 4 or v == "_Unwind_Resume":
            continue
        x, ops, _ = funcs[v][0]
        assert all((x, ops) == (b, f) for b, f, _ in funcs[v])
        helper = dict(name=R.short(v), code=x.hex(), fields=[q for q, _ in ops],
                      refs=[[k, R.short(w) if k == "symbol" else w] for _, (k, w) in ops])
        assert helpers.setdefault(hex(dst), helper) == helper
    return dict(doc, meta=meta, data=data, helpers=helpers), blob


def check(doc, blob):
    print("node #115", R.SHA, R.digest(blob))
    assert doc["target_sha256"] == R.SHA and len(blob) == 1520
    route()
    visitor, seed = R.unpack(doc)
    assert visitor["start"] == VISIT and seed["start"] == SEED
    assert "Rows" in visitor["symbol"] and "next_element_seed" in seed["symbol"]
    assert R.measure(I, [seed], blob)["raw_equal"] == 923
    decoder = shared["Cs"](shared["CS_ARCH_X86"], shared["CS_MODE_64"])
    decoder.detail = True
    seen = set()
    for r, size, raw, fixed in ((visitor, 486, 458, 454), (seed, 1034, 923, 918)):
        a = r["start"]
        t, fr = I.body(a), frames.get(a)
        assert fr["size"] == len(t) == size and r["end"] == a + size
        assert U.compare(fr, frames.read, *(bytes.fromhex(x) for x in doc["meta"][hex(a)])) == (4 if a == VISIT else 0)
        x = blob[r["source_offset"]:][:size]
        assert R.digest(x) == r["source_body_sha256"]
        fields = r["relocations"]
        valid = shared["operands"](decoder, t) & shared["operands"](decoder, x)
        result = R.compare(x, t, fields)
        assert result["relocation_qualified"] and result["raw_equal_bytes"] == raw
        assert result["equal_non_relocation_bytes"] == fixed
        print(hex(a), hex(a+size), "FDE", hex(fr["fde"]), "LSDA", hex(fr["lsda"]),
              R.digest(t), R.digest(x), "raw", raw, "fixed", fixed)
        assert not R.compare(bytes([x[0]^1])+x[1:], t, fields)["relocation_qualified"]
        assert not R.compare(x, t, fields[1:])["relocation_qualified"]
        for q, (k, v) in zip(fields, r["refers"], strict=True):
            off = q["offset"]
            assert off in valid and q["width"] == 4 and q["addend"] == -4 and x[off:off+4] == bytes(4)
            dst = I.operand(a, off)
            print("operand", off, hex(dst), q["kind"], k, v)
            if k == "bytes":
                assert a == VISIT and bytes.fromhex(v) == b"duplicate key" and R.refers(I, a, off, (k, v))
                continue
            if k == "data":
                assert q["kind"] == 2 and a == SEED
                data, v, *pos = doc["data"][str(off)]
                assert I.at(dst, len(data)//2).hex() == data
                if pos:
                    assert struct.unpack("<QQII", bytes.fromhex(data)) == (0, len(v), *pos)
                    assert I.at(I.pointers[dst], len(v)) == v.encode()
                    print("location", v, *pos)
                    continue
                assert dst == 0x647c350 and len(data) == 64
                dst = I.pointers[dst+24]
                assert dst == 0x38db600
            elif q["kind"] == 9:
                token, target = ("grow_one", 0x43bd080) if dst == 0x64e6578 else GOT[dst]
                assert k == "symbol" and token in v and I.pointers[dst] == target
                continue
            else:
                assert k == "symbol" and q["kind"] == 4 and x[off-1] == 0xe8
                if v == "_Unwind_Resume":
                    assert dst == 0x63f0a50
                    continue
                if a == VISIT:
                    assert dst == {154: SEED, 356: 0x3cc4f20, 425: 0x46f3240}[off]
                    if off == 154:
                        assert v == seed["symbol"]
                    continue
            assert doc["helpers"][hex(dst)]["name"] == v
            seen.add(hex(dst))
    assert seen == doc["helpers"].keys() and len(seen) == 11
    for key in sorted(seen):
        h = doc["helpers"][key]
        a = int(key, 16)
        x, t = bytes.fromhex(h["code"]), I.body(a)
        print("helper", key, h["name"], len(x), len(t), R.digest(x), R.digest(t))
        if a == 0x3ef1a90:
            assert (len(x), len(t)) == (207, 102)
            continue
        m = R.compare(x, t, h["fields"])
        assert m["relocation_qualified"]
        assert all(R.refers(I, a, q["offset"], ref) is not False
                   for q, ref in zip(h["fields"], h["refs"], strict=True))
        print(" raw", m["raw_equal_bytes"], "fixed", m["equal_non_relocation_bytes"])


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
        assert R.REL == "research/work-items/RE-005-i3912-json-vote-hash-row"
        R.PREFIX = "node115-aw-json-vote-hash-row-"
        R.REVIEWED_OWNERS[SEED] = ("action-wire", "VoteGlobalAction r L1Map<Hash, bool> StrRead row seed (0x3f4eca0)")
        assert R.register(I, [R.unpack(document)[1]]) == (1, 1034)
        pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
        for f in (js, binary):
            pins[R.REL + "/" + f.name] = R.digest(f.read_bytes())
        shared["base"]["base"]["replace_windows"](R.ROOT, {}, pins)
