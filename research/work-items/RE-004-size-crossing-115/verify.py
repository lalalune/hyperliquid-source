"""RE-004 #3908. Check the size sign transition and the conversion error formatter."""
from hashlib import sha256
from pathlib import Path
import json
import runpy
import struct
import sys

import capstone

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
scale = runpy.run_path("research/work-items/RE-004-spot-scale-115/verify.py")
u, d, objects, compare, placed = (scale[k] for k in ("u", "d", "objects", "compare", "placed"))
START, DEBUG, INSERT = 0x50ebc20, 0x41d5100, 0x51d3200
ALERT, UNWRAP, VTABLE = 0x64e4ea8, 0x64df6a0, 0x6484120
LOC_A, LOC_U, MESSAGE = 0x6482770, 0x6482758, 0x7c95fa
DEST = [INSERT, INSERT, LOC_A, ALERT, LOC_A, ALERT, MESSAGE, VTABLE, LOC_U, UNWRAP]
DEBUG_DEST = [0x7c805b, 0x46e7c4, 0x46dc890, 0x46e7c5, 0x64078f8, 0x46dc890, 0x46e7c2, 0x46e84d]


def dependencies(f):
    rel = f.image.relative()
    assert rel[ALERT] == 0x4524e40 and rel[UNWRAP] == 0x1680c30
    assert f.get(INSERT)["size"] == 547
    assert f.read(VTABLE, 32) == struct.pack("<QQQQ", 0, 0, 1, 0)
    assert not any(VTABLE <= p < VTABLE+24 for p in rel)
    assert rel[VTABLE+24] == DEBUG and f.read(DEBUG_DEST[0], 15) == b"TryFromIntError"
    assert f.read(MESSAGE, 43) == b"called `Result::unwrap()` on an `Err` value"
    for loc, path, line in [(LOC_A, b"l1/src/qtys/impl_sz.rs", 39), (LOC_U, b"l1/src/qtys/mod.rs", 848)]:
        assert f.read(rel[loc], len(path)) == path
        assert struct.unpack("<QII", f.read(loc+8, 16)) == (len(path), line, 1)
        print(hex(loc), path.decode(), line, 1)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, at in [(0x5901dd0, 0x590325f), (0x5909b30, 0x590afbf)]:
        assert f.get(a)["size"] == 16153
        ins = {p: (m, op) for p, _, m, op in cs.disasm_lite(f.read(a, 16153), a)}
        assert ins[at-8] == ("lea", "rcx, [rsp + 0x158]")
        assert ins[at] == ("call", hex(START))
        assert ins[at+5] == ("mov", "eax, dword ptr [rsp + 0x790]")
        print(hex(a), hex(at), *ins[at])


def extract(directory, f):
    rows, definitions = {}, {}
    for path in directory.glob("libsign.sign.*.o"):
        obj = objects.Object(path.read_bytes())
        definitions.update({name: n for name, _, _, n in obj.functions if "6insert17h" in name})
        for sym, body, _, cie, cfi, lsda in u.object_frames(obj, {530, 293}):
            if sym == "convert":
                va, dest = START, DEST
            elif "TryFromIntError" in sym and "Debug" in sym:
                va, dest = DEBUG, DEBUG_DEST
            else:
                continue
            assert va not in rows and lsda is None
            rels, data = [], {}
            fields = objects.relocations(obj, ".text."+sym)
            for addr, (p, k, label, index, off, add) in zip(dest, fields, strict=True):
                assert add == -4 and body[p:p+4] == bytes(4) and off == 0
                if addr == INSERT:
                    assert k == 4 and "BTreeMap" in label and "6insert17h" in label
                elif addr in (ALERT, UNWRAP):
                    assert k == 9 and label.endswith("overflow_event" if addr == ALERT else "result13unwrap_failed")
                elif addr == VTABLE:
                    assert k == 2 and obj.data[label] == f.read(addr, 32)
                    (pos, kind, method, _, value, delta), = objects.relocations(obj, label)
                    assert (pos, kind, value, delta) == (24, 1, 0, 0)
                    data["debug"] = method
                elif addr in (MESSAGE, DEBUG_DEST[0]):
                    assert k == 2 and obj.data[label] == f.read(addr, 43 if addr == MESSAGE else 15)
                elif addr in (LOC_A, LOC_U):
                    assert k == 2
                    _, length, line, column = struct.unpack("<QQII", obj.data[label])
                    (pos, kind, _, i, base, delta), = objects.relocations(obj, label)
                    assert (pos, kind) == (0, 1)
                    start = base + delta
                    src = obj.data[obj.sections[i]["name"]][start:start+length].decode()
                    want = ["l1/src/qtys/impl_sz.rs", 39, 1] if addr == LOC_A else ["l1/src/qtys/mod.rs", 848, 1]
                    data[hex(addr)] = dict(source_location=[src, line, column],
                                           target_location_equal=[src, line, column] == want)
                else:
                    assert va == DEBUG and k == (4 if addr == 0x46dc890 else 2)
                rels.append(dict(offset=p, width=4, kind=k, symbol=label, addend=add))
            rows[va] = dict(symbol=sym, body=body.hex(), relocations=rels, destinations=dest,
                            cie=cie.hex(), cfi=cfi.hex(), data=data)
    assert rows[START]["data"]["debug"] == ".text."+rows[DEBUG]["symbol"]
    insert, = {r["symbol"] for r in rows[START]["relocations"][:2]}
    assert definitions[insert] == 489
    rows[START]["data"]["insert_extents"] = [definitions[insert], f.get(INSERT)["size"]]
    return rows


def report(directory):
    f = u.Frames(d.read_target(d.NODE.read_bytes()))
    dependencies(f)
    rows = extract(directory/"first", f)
    assert rows == extract(directory/"second", f)
    print("BTreeMap::insert source / target", rows[START]["data"]["insert_extents"])
    for a, n, raw in [(START, 530, 492), (DEBUG, 293, 263)]:
        row = rows[a]
        frame = f.get(a)
        body, target = bytes.fromhex(row["body"]), f.read(a, n)
        assert frame["size"] == len(body) == n and frame["lsda"] is None
        assert u.compare(frame, f.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), None) == 0
        result = compare(body, target, row["relocations"])
        assert result["raw_equal_bytes"] == raw and result["relocation_qualified"]
        resolved = placed(row, a)
        assert resolved == target and placed(row, a+1) != target
        masked = 0
        for i in range(n):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            if compare(body, corrupt, row["relocations"])["relocation_qualified"]:
                masked += 1
                assert resolved != corrupt
        assert masked == len(row["relocations"])*4
        print(hex(a), "FDE", hex(frame["fde"]), "raw", raw, "placed", n, "CIE/CFI equal",
              "mutations rejected", n, "including masked", masked)
        row.update(start=a, end=a+n, fde=frame["fde"], source_body_sha256=sha256(body).hexdigest(),
                   target_body_sha256=sha256(target).hexdigest(), comparison=result)
    rows[START]["source_offset"] = 0
    return bytes.fromhex(rows[START]["body"]), dict(target_sha256=d.SHA, records=[rows[START]], formatter=rows[DEBUG])


if __name__ == "__main__":
    print("RE-004 #115", d.SHA)
    blob, doc = report(Path(sys.argv[1]))
    for name, content in (("bodies.bin", blob), ("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        if sys.argv[2:] == ["--write"]:
            (HERE / name).write_bytes(content)
        assert (HERE / name).read_bytes() == content
        print(name, sha256(content).hexdigest())
