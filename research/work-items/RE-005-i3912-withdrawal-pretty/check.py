"""RE-005 #3912 · Pretty VoteEthFinalizedWithdrawalAction and its field writers."""
import argparse
import json
from pathlib import Path
import runpy
import sys

PACKETS = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKETS / "RE-010-alt-action-serializers"))
import rebuild as R
from byte_windows_io import replace_windows

if not __debug__:
    raise SystemExit("assertions required")
BASE = runpy.run_path(str(PACKETS / "RE-010-node115-error-drop-copies/verify.py"))
U, D, OBJ = BASE["u"], BASE["d"], BASE["last"]


def objects(folder):
    ambiguous = set()
    funcs = {}
    for p in sorted(folder.glob("*.rcgu.o")):
        if p.read_bytes()[:4] != b"\x7fELF":
            continue
        for name, b, f in R.read_object(p)[0]:
            if name in funcs and funcs[name][1:] != (b, f):
                ambiguous.add(name)
            funcs[name] = p, b, f
    return {s: row for s, row in funcs.items() if s not in ambiguous}




START = 0x291b170
CALLER = 0x2bc95f0
NAME = "..VoteEthFinalizedWithdrawalAction$GT$9serialize"
GOT = {0x64e0b08: 0x5c54800, 0x64df730: 0x1680e60}
GAPS = {0x260fcc0: (513, 784), 0x26077c0: (522, 520)}
DESTS = {38: 0x260fcc0, 114: 0x26077c0, 215: 0x2630fd0, 249: 0x26077c0,
         350: 0x2630fd0, 388: 0x25a3fb0, 423: 0x259bc50, 457: 0x258f0a0,
         470: 0x293bcc0, 498: 0x64e0b08, 535: 0x64df730, 562: 0x231e050, 601: 0x231e050}
KEYS = ["VoteEthFinalizedWithdrawalAction", "user", "destination", "nonce", "usd", "ethTxHash",
        "internal error: entered unreachable code"]


def collect(folder):
    fs = objects(folder / "direct")
    (sym,) = [s for s, (_, b, _) in fs.items() if NAME in s and len(b) == 617]
    (caller,) = [s for s, (_, _, f) in fs.items() if "..Action$GT$9serialize" in s
                 and any(r["offset"] == 1717 and ref == ("symbol", sym) for r, ref in f)]
    _, body, fields = fs[sym]
    # Resolve the two external data references from the defining codegen unit.
    definitions = {}
    for p in sorted((folder / "direct").glob("*.rcgu.o")):
        if p.read_bytes()[:4] == b"\x7fELF":
            for name, value in R.read_object(p)[1].items():
                if any(ref == ("symbol", name) for _, ref in fields):
                    assert name not in definitions
                    definitions[name] = value
                    if value == ("data", None):
                        data = p.read_bytes()
                        section, = [x for x in R.sections(data) if x["name"] == ".data.rel.ro." + name]
                        at = section["offset"]
                        assert section["size"] == 24
                        location = data[at:at+24].hex()
    assert len(definitions) == 2
    fields = [(r, definitions[v] if k == "symbol" and r["kind"] == 2 else (k, v))
              for r, (k, v) in fields]
    records, blob = R.records(image, {START: ((sym, body, fields), "literals")}, b"")
    pending = {START: sym}
    gaps = {}
    for r, (k, v) in fields:
        if k == "symbol":
            at = image.operand(START, r["offset"])
            if at in GAPS:
                gaps[hex(at)] = [R.short(v), len(fs[v][1]), R.digest(fs[v][1])]
            else:
                assert pending.setdefault(GOT.get(at, at), v) == v
    details = []
    for addr, name in pending.items():
        file, b, rels = fs[name]
        if addr == START:
            rels = fields
        (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(file.read_bytes()), {len(b)})
                                        if z[0] == name]
        assert raw == b
        refs = [[r, k, R.short(v) if k == "symbol" else v, image.operand(addr, r["offset"])]
                for r, (k, v) in rels]
        details.append(dict(start=addr, name=R.short(name), body=None if addr == START else b.hex(),
                            source=R.digest(b), target=R.digest(image.body(addr)), operands=refs,
                            cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex() if lsda else None,
                            result=R.compare(b, image.body(addr), [r for r, _ in rels])))
    derived = objects(folder / "two")
    _, prev, old = derived[sym]
    assert prev == body
    (usd,) = [derived[v][1] for r, (_, v) in old if r["offset"] == 423]
    shared = objects(folder / "shared")[sym][1]
    return dict(target_sha256=R.SHA, records=records, details=details, gaps=gaps,
                location=location, caller=[caller, len(fs[caller][1]), R.digest(fs[caller][1])],
                derived=[len(usd), R.digest(usd)], shared=[len(shared), R.digest(shared)]), blob


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA
    assert image.ends[CALLER] == CALLER + 9713
    assert CALLER + 1716 == 0x2bc9ca4 and image.at(0x2bc9ca4, 1) == b"\xe8"
    assert image.operand(CALLER, 1717) == START
    assert "..Action$GT$9serialize" in doc["caller"][0] and doc["caller"][1] == 9714
    assert doc["derived"][0] == 251 and doc["shared"][0] == 595
    assert len(blob) == 617 and image.ends[START] == 0x291b3d9
    section, = [x for x in image.sections if x["name"] == ".rela.dyn"]
    rela = {a: (info, add) for a, info, add in R.rows(image.at(section["address"], section["size"]))}
    for slot, value in GOT.items():
        assert rela[slot] == (8, value)
    assert rela[0x6433bb0] == (8, 0x449ad3)
    assert image.at(0x449ad3, 59).endswith(b"serde_json/src/ser.rs")
    assert bytes.fromhex(doc["location"])[8:] == bytes.fromhex("1d00000000000000980200002a000000")
    assert image.at(0x6433bb8, 16) == bytes.fromhex("3b00000000000000980200002a000000")
    for addr, (n, m) in GAPS.items():
        assert doc["gaps"][hex(addr)][1] == n and len(image.body(addr)) == m
    record, = doc["records"]
    assert record["start"] == START and record["end"] == START + 617 and NAME in record["symbol"]
    print(R.SHA, R.measure(image, doc["records"], blob))
    print("shared address", doc["shared"][0], "derived usd", doc["derived"][0],
          "caller", doc["caller"][1], "vs 9713, header 513 vs 784, key 522 vs 520")
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    rows = {x["start"]: x for x in doc["details"]}
    assert set(rows) == {GOT.get(a, a) for a in DESTS.values() if a not in GAPS} | {START}
    assert len(rows) == len(doc["details"])
    matched = 0
    for addr, item in rows.items():
        b = blob if addr == START else bytes.fromhex(item["body"])
        n = len(b)
        assert image.ends[addr] == addr + n
        assert R.digest(b) == item["source"] and R.digest(image.body(addr)) == item["target"]
        args = [bytes.fromhex(item[k]) if item[k] else None for k in ("cie", "cfi", "lsda")]
        delta = U.compare(frames.get(addr), frames.read, *args)
        refs = item["operands"]
        fields = [f for f, *_ in refs]
        for f, k, v, dest in refs:
            pos = f["offset"]
            assert f["width"] == 4 and f["addend"] == -4
            assert image.operand(addr, pos) == dest
            if k == "bytes":
                assert R.refers(image, addr, pos, (k, v))
                assert not R.refers(image, addr, pos, (k, bytes([int(v[:2], 16)^1]).hex()+v[2:]))
            resolved = GOT.get(dest, dest)

            if addr == START:
                if k == "symbol":
                    assert DESTS[pos] == dest
                    if dest in GOT:
                        assert f["kind"] == 9 and b[pos-2:pos] == b"\xff\x15"
                    else:
                        assert f["kind"] == 4 and b[pos-1] == 0xe8
                    if dest in GAPS:
                        assert doc["gaps"][hex(dest)][0] == v
                    else:
                        assert rows[resolved]["name"] == v
                        matched += 1
                elif k == "data":
                    assert f["kind"] == 2 and pos == 524 and dest == 0x6433bb0
                else:
                    assert k == "bytes" and f["kind"] == 2
        result = R.compare(b, image.body(addr), fields)
        assert result == item["result"] and result["relocation_qualified"]
        if addr == START:
            assert fields == record["relocations"] and item["name"] == record["symbol"]
            assert [[k, v] for _, k, v, _ in refs] == record["refers"]
            assert {f["offset"]: d for f, k, _, d in refs if k == "symbol"} == DESTS
            assert [bytes.fromhex(v).decode() for _, k, v, _ in refs if k == "bytes"] == KEYS
            assert len(fields) == 21 and result["equal_non_relocation_bytes"] == 533
            assert not U.same_text(b[:-1], bytes(n), image.body(addr))
            for idx in (0, 37, 131, 167, 266, 422, n-1):
                bad = bytearray(b)
                bad[idx] ^= 1
                assert not R.compare(bad, image.body(addr), fields)["relocation_qualified"]
        print(hex(addr), n, "raw", result["raw_equal_bytes"], "fixed", result["equal_non_relocation_bytes"],
              "CFI padding delta", delta, "LSDA bytes", len(args[2] or b""))
    assert matched == 10
    print("10/13 calls match outside relocations. Literal and mutation controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (1, 617)
    pins = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for filename in ("comparison.json", "bodies.bin"):
        pins[R.REL + "/" + filename] = R.digest((HERE / filename).read_bytes())
    replace_windows(R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    image = R.Image(R.NODE.read_bytes())
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.objects:
        doc, blob = collect(args.objects)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc["records"])
