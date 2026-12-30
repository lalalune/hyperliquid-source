"""RE-005 #3912. Bind five existing drop windows through the boxed Action table."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
base = runpy.run_path(str(PACKETS / "RE-005-action-hip3-drop-21d9490/census.py"))
R, U, OBJ, frames, image, BOX = (base[k] for k in ("R", "U", "OBJ", "frames", "image", "BOX"))
CASES = {
    24: (0x21d60e0, "ValidatorL1UpdateReferenceOracleAction", 293, 14),
    36: (0x21d8a50, "TwapDetailsWire", 89, 2),
    69: (0x21d91f0, "SendAssetAction", 135, 6),
    75: (0x21dbcc0, "SendToEvmWithDataAction", 113, 4),
    81: (0x21daa90, "AgentSendAssetAction", 135, 6),
}


def collect(folder):
    funcs = {}
    children = {}
    for path in sorted(folder.glob("drop83.*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for sym, body, ops in R.read_object(path)[0]:
            if "BTreeMap" in sym or "VecDeque" in sym or "drop_in_place" in sym:
                children[sym] = (body, ops)
            if "drop_in_place" in sym:
                assert sym not in funcs
                funcs[sym] = path, body, ops
    parent, = [s for s in funcs if "boxed..Box" in s and "..Action$GT$$GT$" in s]
    _, box, fields = funcs[parent]
    table, = [v for q, (k, v) in fields if k == "table" and q["offset"] == 43 and q["kind"] == 2]
    rows, helpers = [], {}
    for tag, (a, name, length, count) in CASES.items():
        s, = [sym for sym in funcs if ".." + name + "$GT$17" in sym]
        p, body, rel = funcs[s]
        arg, = [q for q, ref in fields if ref == ("symbol", s)]
        (_, code, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(p.read_bytes()), {length})
                                        if r[0] == s]
        assert code == body
        if tag == 24:
            for q, (kind, v) in rel:
                if q["kind"] == 4 and v != "_Unwind_Resume":
                    x, refs = children[v]
                    helpers[v] = dict(text=x.hex(), ops=[(f, R.short(name)) for f, (_, name) in refs])
        rows.append(dict(tag=tag, symbol=R.short(s), parent_operand=arg, text=body.hex(),
                         cie=cie.hex(), cfi=cfi.hex(), lsda=(lsda or b"").hex(), ops=rel, target_sha256=R.digest(image.body(a))))
    return dict(target_sha256=R.SHA, parent=R.short(parent), box=box.hex(), slots=table, rows=rows, helpers=helpers)


def readers(symbols):
    folder = PACKETS / "RE-010-alt-action-deserializers"
    doc = json.loads((folder / "comparison.json").read_text(encoding="utf-8"))
    assert doc["target_sha256"] == R.SHA
    pool = (folder / "bodies.bin").read_bytes()
    hits = {a: [] for a in symbols.values()}
    for row in R.unpack(doc):
        a = row["start"]
        if not 0x1400000 <= a < 0x2624460:
            continue
        for q, (kind, sym) in zip(row["relocations"], row["refers"], strict=True):
            if kind != "symbol" or sym not in symbols:
                continue
            site = q["offset"]
            dest = image.operand(a, site)
            if dest not in hits:
                continue
            assert q["kind"] == 4 and symbols[sym] == dest and image.at(a+site-1, 1) == b"\xe8"
            t = image.body(a)
            off = row["source_offset"]
            src = pool[off:off+len(t)]
            assert R.digest(src) == row["source_body_sha256"]
            assert R.compare(src, t, row["relocations"])["relocation_qualified"]
            hits[dest].append((hex(a), hex(a+site-1)))
    assert [len(hits[CASES[i][0]]) for i in CASES] == [0, 6, 3, 0, 4]
    for dest, refs in hits.items():
        print(hex(dest), "qualified decoder calls", refs)
    fields = {0x5e6f83: "destinationRecipient", 0x5e6f97: "addressEncoding",
              0x5e6fa6: "destinationChainId", 0x4591f0: "gasLimit", 0x45a158: "data"}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    for a in (0x201e360, 0x20a9130, 0x202abc0, 0x206b4b0):
        tag = 75 if a in (0x201e360, 0x20a9130) else 24
        if tag == 24:
            fields = {0x5e77a4: "oraclePxs", 0x5e611d: "externalPerpPxs", 0x5e8a6e: "scalarUpdates"}
        calls, names = [], {}
        for ins in cs.disasm(image.body(a), a):
            if ins.mnemonic == "call" and ins.bytes[0] == 0xe8 and ins.operands[0].imm == CASES[tag][0]:
                calls.append(hex(ins.address))
            if ins.mnemonic == "lea" and "rip" in ins.op_str:
                d = ins.address+ins.size+ins.disp
                if d in fields:
                    assert image.at(d, len(fields[d])) == fields[d].encode()
                    names[fields[d]] = hex(d)
        assert calls and set(names) == set(fields.values())
        print(hex(a), len(image.body(a)), "tag", tag, "calls", calls, names)


def bind(sym):
    for needle, dest in (("_rjem_sdallocx", 0x64df4a0), ("_Unwind_Resume", 0x63f0a50),
                         ("panic_in_cleanup", 0x64df4c0), ("dying_next", 0x2440700),
                         ("BTreeMap", 0x2471fd0), ("VecDeque", 0x24fa670),
                         ("..ScalarUpdates", 0x21d6d70), ("..L1Map", 0x21d8370)):
        if needle in sym:
            return dest
    raise ValueError(sym)


def verify(d):
    assert R.digest(R.NODE.read_bytes()) == R.SHA == d["target_sha256"]
    print("RE-005 #3912 node #115", R.SHA)
    box, slots = bytes.fromhex(d["box"]), d["slots"]
    t = image.body(BOX)
    table = base["boxed_route"]()
    assert len(box) == 1237 and len(slots) == 90 and len(t) == 1582
    assert box[5:36] == t[9:40] and box[40:43] == t[44:47] and box[47:56] == t[51:60]
    print("Parent", hex(BOX), R.digest(t), d["parent"], len(box), "vs", len(t), "unequal")
    assert box[slots[7]:slots[7]+19] == image.at(int(table["slots"][7], 16), 19)
    print("Tag 8 EvmRawTx before branch", box[slots[7]:slots[7]+19].hex())
    assert image.pointers[0x64df4c0] == 0x1680cab
    assert {bind(s) for s in d["helpers"]} == {0x2471fd0, 0x24fa670, 0x21d6d70, 0x21d8370}
    for sym, helper in d["helpers"].items():
        a = bind(sym)
        raw = bytes.fromhex(helper["text"])
        rows = helper["ops"]
        c = R.compare(raw, image.body(a), [q for q, _ in rows])
        assert c["relocation_qualified"]
        for q, name in rows:
            assert image.operand(a, q["offset"]) == bind(name)
        print("Oracle helper", hex(a), len(raw), "fixed equal", c["equal_non_relocation_bytes"],
              "references", [hex(bind(v)) for _, v in rows])
    symbols, bodies, calls = {}, {}, {}
    assert [r["tag"] for r in d["rows"]] == list(CASES)
    for r in d["rows"]:
        tag = r["tag"]
        a, name, size, n = CASES[tag]
        assert ".." + name + "$GT$" in r["symbol"]
        symbols[r["symbol"]] = a
        start, dst = slots[tag-1], int(table["slots"][tag-1], 16)
        assert slots.count(start) == table["slots"].count(hex(dst)) == 1
        if tag == 36:
            assert box[start:start+17] == image.at(dst, 17)
            assert box[start+17] == 0x74 and image.at(dst+17, 2) == b"\x0f\x84"
            assert start+19+struct.unpack_from("b", box, start+18)[0] == slots[4]
            assert image.operand(dst, 19) == int(table["slots"][4], 16)
            start += 19
            dst += 23
        assert box[start:start+5] == image.at(dst, 5) == b"\x48\x8d\x7b\x08\xe8"
        assert r["parent_operand"] == dict(offset=start+5, kind=4, width=4, addend=-4)
        assert image.operand(dst, 5) == a
        calls[tag] = dst + 4
        print(tag, name, "source call", start+4, "target call", hex(dst+4), "to", hex(a))
        body, target = bytes.fromhex(r["text"]), image.body(a)
        bodies[tag] = body
        assert len(body) == len(target) == size and R.digest(target) == r["target_sha256"]
        frame = frames.get(a)
        assert U.compare(frame, frames.read, bytes.fromhex(r["cie"]), bytes.fromhex(r["cfi"]), bytes.fromhex(r["lsda"]) or None) == 0
        rel = [q for q, _ in r["ops"]]
        c = R.compare(body, target, rel)
        assert len(rel) == n and c["relocation_qualified"] and c["raw_equal_bytes"] == (245 if tag == 24 else size-4*n)
        linked = bytearray(body)
        for q, ref in r["ops"]:
            k = q["offset"]
            assert ref[0] == "symbol"
            dest = bind(ref[1])
            if dest != 0x64df4a0:
                assert tag == 24 and (ref[1] in d["helpers"] or dest in (0x63f0a50, 0x64df4c0))
            assert q == dict(offset=k, width=4, kind=9 if dest in (0x64df4a0, 0x64df4c0) else 4, addend=-4)
            assert body[k:k+4] == bytes(4) and image.pointers[0x64df4a0] == 0x635de30
            struct.pack_into("<i", linked, k, dest-a-k-4)
        assert linked == target
        print("FDE", hex(frame["fde"]), size, "raw", c["raw_equal_bytes"], "fixed", size-4*n,
              "bindings", [(q["offset"], hex(bind(v))) for q, (_, v) in r["ops"]],
              "CIE/CFI equal, LSDA bytes", len(r["lsda"])//2)
        assert not U.same_text(body[:-1], bytes(size), target)
        bad = bytearray(target)
        bad[0] ^= 1
        assert not R.compare(body, bad, rel)["relocation_qualified"]
        bad = bytearray(target)
        bad[rel[0]["offset"]] ^= 1
        assert R.compare(body, bad, rel)["relocation_qualified"] and linked != bad
    scalar, = [bytes.fromhex(v["text"]) for k, v in d["helpers"].items() if bind(k) == 0x21d6d70]
    delta = [(i, x, y) for i, (x, y) in enumerate(zip(bodies[36], scalar, strict=True)) if x != y]
    assert delta == [(51, 32, 24), (65, 40, 32)]
    assert not R.compare(scalar, image.body(CASES[36][0]), [q for q, _ in d["rows"][1]["ops"]])["relocation_qualified"]
    print("Equal-length TwapDetailsWire vs ScalarUpdates rejected", delta)
    assert bodies[69] == bodies[81] and len(set(bodies.values())) == 4
    # The paired send helpers cannot be told apart by the object text.
    # Their rel32 destinations must still agree with the reader assignments.
    for i, j in ((69, 81), (81, 69)):
        site = calls[i]
        wrong = struct.pack("<i", CASES[j][0] - site - 5)
        assert site + 5 + struct.unpack("<i", wrong)[0] != CASES[i][0]
        assert image.at(site+1, 4) != wrong
    print("Tags 69 and 81 share object text but reject exchanged call displacements")
    assert bodies[75].endswith(bytes.fromhex("488b4360488b7368488b4020488b53704883c3784889df5bffe0"))
    readers(symbols)
    print("Four distinct text bodies. Truncation, initial opcode mutation and wrong displacement rejected per row.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    path = HERE / "records.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        text = json.dumps(collect(a), indent=1) + "\n"
        assert text == json.dumps(collect(b), indent=1) + "\n"
        if args.write:
            path.write_text(text, encoding="utf-8")
        assert text == path.read_text(encoding="utf-8")
    verify(json.loads(path.read_text(encoding="utf-8")))
