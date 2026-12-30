"""RE-005 #3912 · Compact SystemSendAssetAction and VoteEthFinalizedWithdrawalAction, field writers and error exit."""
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



START = 0x290d800
CALLER = 0x2bd0ef0
SLOT = 0x64e0b08
ERROR = 0x5c54800
NAME = "..SystemSendAssetAction$GT$9serialize"
DESTS = {32: 0x26101a0, 116: 0x259da10, 158: 0x25979f0, 199: 0x2592590,
         245: 0x2592590, 291: 0x25a0120, 336: 0x2599a10, 394: 0x2317660, 426: SLOT}
KEYS = ["SystemSendAssetAction", "destination", "fromSubAccount", "sourceDexOrSpot",
        "destinationDexOrSpot", "token", "wei", "}"]
VOTE = 0x291b6d0
VOTE_NAME = "..VoteEthFinalizedWithdrawalAction$GT$9serialize"
VOTE_KEYS = ["VoteEthFinalizedWithdrawalAction", "user", "destination", "nonce", "usd", "ethTxHash", "}"]
VOTE_DESTS = {32: 0x26101a0, 116: 0x259da10, 158: 0x259da10, 200: 0x2590e90,
              246: 0x2599a10, 287: 0x2599420, 345: 0x2317660, 377: SLOT}
# Only the two payload writers are registered.
INNER = {0x25bf330, 0x26310e0, 0x2caca90, 0x25fba40, 0x1680e60, 0x141e251,
         0x1680cab, 0x1681da0, 0x1681e40}
GOT = {SLOT: ERROR, 0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4c0: 0x1680cab,
       0x64df520: 0x1681da0, 0x64df730: 0x1680e60, 0x64df848: 0x1681e40,
       0x64e4d08: 0x2eabb50, 0x64e13d8: 0x946dcc, 0x64e13e0: 0x946ecc}
TABLES = {0x64e13d8: 256, 0x64e13e0: 16}
GAPS = {0x231e050: (127, 142), 0x5c548e0: (45, 239), 0x2eabb50: (558, 398)}


def collect(folder):
    funcs = objects(folder / "direct")
    (sym,) = [s for s, (_, b, _) in funcs.items() if NAME in s and len(b) == 436]
    _, body, fields = funcs[sym]
    (caller,) = [s for s, (_, _, f) in funcs.items() if "..Action$GT$9serialize" in s and
                 any(r["offset"] == 1402 and ref == ("symbol", sym) for r, ref in f)]
    vote = objects(folder / "vote")
    (vsym,) = [s for s, (_, b, _) in vote.items() if VOTE_NAME in s and len(b) == 387]
    _, vb, vf = vote[vsym]
    assert any(r["offset"] == 1717 and ref == ("symbol", vsym) for r, ref in vote[caller][2])
    assert len(funcs[vsym][1]) == 364 and len(vote[caller][1]) == 9702
    records, _ = R.records(image, {START: ((sym, body, fields), "literals"),
                                   VOTE: ((vsym, vb, vf), "literals")}, b"")
    primary = funcs
    details, blob, seen = [], b"", {}
    gaps, data, names = {}, {}, {}
    pending = [(START, sym, primary), (VOTE, vsym, vote)]
    while pending:
        addr, name, funcs = pending.pop(0)
        if addr in seen:
            assert seen[addr] == (R.short(name), funcs[name][1])
            assert R.compare(funcs[name][1], image.body(addr), [q for q, _ in funcs[name][2]])["relocation_qualified"]
            continue
        seen[addr] = R.short(name), funcs[name][1]
        file, b, rels = funcs[name]
        assert len(image.body(addr)) == len(b)
        (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(file.read_bytes()), {len(b)})
                                        if z[0] == name]
        assert b == raw
        refs = []
        for field, (kind, val) in rels:
            dest = image.operand(addr, field["offset"])
            ref = R.short(val) if kind == "symbol" else val
            refs.append([field, kind, ref, dest])
            resolved = GOT.get(dest, dest)
            if dest in TABLES:
                names[dest] = val
            if resolved in GAPS:
                source = funcs[val][1]
                gaps[hex(resolved)] = [len(source), R.digest(source)]
            if kind == "symbol" and (addr in (START, VOTE) or resolved in INNER):
                if dest == DESTS[32]:
                    assert "serialize_struct" in val and len(funcs[val][1]) == 474
                    header = [R.short(val), len(funcs[val][1]), R.digest(funcs[val][1])]
                else:
                    pending.append((resolved, val, funcs))
        details.append(dict(start=addr, name=R.short(name), offset=len(blob), size=len(b),
                            source=R.digest(b), target=R.digest(image.body(addr)), operands=refs,
                            cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex() if lsda else None,
                            result=R.compare(b, image.body(addr), [r for r, _ in rels])))
        blob += b
    for file in sorted((folder / "direct").glob("*.rcgu.o")):
        if file.read_bytes()[:4] != b"\x7fELF":
            continue
        defs = R.read_object(file)[1]
        for slot, label in names.items():
            if label in defs:
                kind, value = defs[label]
                assert kind == "bytes" and hex(slot) not in data
                data[hex(slot)] = [R.short(label), value]
    old = objects(folder / "original")[sym]
    _, prev, operands = old
    assert any("serialize_field" in v for r, (k, v) in operands if k == "symbol" and r["offset"] == 268)
    control = objects(folder / "derived")
    _, row, calls = control[sym]
    assert row == body
    sizes = [len(control[v][1]) for r, (k, v) in calls if r["offset"] in (291, 336)]
    return dict(target_sha256=R.SHA, records=records, details=details, header=header, gaps=gaps, tables=data,
                caller=[R.short(caller), len(primary[caller][1]), R.digest(primary[caller][1])],
                vote_caller=[len(vote[caller][1]), R.digest(vote[caller][1])], vote_control=[364, R.digest(primary[vsym][1])],
                original=[len(prev), R.digest(prev)], derived=sizes), blob


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA
    assert image.ends[CALLER] == CALLER + 9713
    assert CALLER + 1401 == 0x2bd1469 and image.at(0x2bd1469, 1) == b"\xe8"
    assert image.operand(CALLER, 1402) == START
    assert "..Action$GT$9serialize" in doc["caller"][0] and doc["caller"][1] == 9714
    assert doc["original"][0] == 394 and doc["derived"] == [486, 486]
    assert doc["header"][1] == 474 and len(image.body(DESTS[32])) == 467
    section, = [x for x in image.sections if x["name"] == ".rela.dyn"]
    rela = {a: (info, add) for a, info, add in R.rows(image.at(section["address"], section["size"]))}
    for slot, value in GOT.items():
        assert rela[slot] == (8, value)
    for slot, n in TABLES.items():
        value = bytes.fromhex(doc["tables"][hex(slot)][1])
        assert len(value) == n and value == image.at(GOT[slot], n)
    for addr, (n, m) in GAPS.items():
        assert doc["gaps"][hex(addr)][0] == n and len(image.body(addr)) == m
    record, other = doc["records"]
    assert image.at(0x2bd15a4, 1) == b"\xe8" and image.operand(CALLER, 1717) == VOTE
    assert doc["vote_caller"][0] == 9702 and doc["vote_control"][0] == 364
    assert other["start"] == VOTE and other["end"] == VOTE + 387 and VOTE_NAME in other["symbol"]
    assert record["start"] == START and record["end"] == START + 436 and NAME in record["symbol"]
    print(R.SHA, R.measure(image, doc["records"], blob))
    print("original", doc["original"][0], "derived token/wei", doc["derived"],
          "caller", doc["caller"][1], "vs 9713, header", doc["header"][1], "vs 467")
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    rows = {x["start"]: x for x in doc["details"]}
    assert set(rows) == ((set(DESTS.values()) | set(VOTE_DESTS.values())) - {SLOT, DESTS[32]}) | INNER | {START, VOTE, ERROR}
    assert len(rows) == len(doc["details"])
    total = 0
    for addr, item in rows.items():
        if addr in (START, VOTE):
            record, dests, keys = ((doc["records"][0], DESTS, KEYS) if addr == START else
                                   (other, VOTE_DESTS, VOTE_KEYS))
        n = item["size"]
        assert item["offset"] == total and image.ends[addr] == addr + n
        b = blob[total:total+n]
        total += n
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
            if dest in TABLES:
                assert k == "symbol" and v == doc["tables"][hex(dest)][0]
            if resolved in rows:
                assert k == "symbol" and v == rows[resolved]["name"]
            if addr in (START, VOTE):
                if k == "symbol":
                    assert dests[pos] == dest
                    if dest == SLOT:
                        assert f["kind"] == 9 and b[pos-2:pos] == b"\xff\x15" and "Error6syntax" in v
                    else:
                        assert f["kind"] == 4 and b[pos-1] == 0xe8
                else:
                    assert k == "bytes" and f["kind"] == 2
        result = R.compare(b, image.body(addr), fields)
        assert result == item["result"] and result["relocation_qualified"]
        if addr in (START, VOTE):
            assert fields == record["relocations"] and item["name"] == record["symbol"]
            assert [[k, v] for _, k, v, _ in refs] == record["refers"]
            assert {f["offset"]: d for f, k, _, d in refs if k == "symbol"} == dests
            assert refs[1][2] == doc["header"][0] and "serialize_struct" in refs[1][2]
            assert [bytes.fromhex(v).decode() for _, k, v, _ in refs if k == "bytes"] == keys
            assert result["equal_non_relocation_bytes"] == (368 if addr == START else 327)
            assert not U.same_text(b[:-1], bytes(n), image.body(addr))
            for idx in (0, 31, 272 if addr == START else 266, n-12, n-1):
                bad = bytearray(b)
                bad[idx] ^= 1
                assert not R.compare(bad, image.body(addr), fields)["relocation_qualified"]
        print(hex(addr), n, "raw", result["raw_equal_bytes"], "fixed", result["equal_non_relocation_bytes"],
              "CFI padding delta", delta, "LSDA bytes", len(args[2] or b""))
    assert total == len(blob)
    assert all(any(GOT.get(dest, dest) == a for row in rows.values() for _, _, _, dest in row["operands"]) for a in INNER)
    print("15/17 calls match outside relocations, nine unique destinations. Literal and mutation controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (2, 823)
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
