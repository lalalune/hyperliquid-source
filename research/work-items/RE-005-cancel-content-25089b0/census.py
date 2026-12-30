"""Static node #115 Cancel vector comparison. Never load either image as code."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-005-user-abstraction-240dc20/census.py"))
Image, SHA, digest, pc, compare, objects = (
    base[k] for k in ("Image", "SHA", "digest", "pc", "compare", "objects")
)
JSON, RMP = 0x25089b0, 0x250c230
NEW = {JSON: "JSON", RMP: "MessagePack"}
SIZES = {JSON: 1493, RMP: 1511}
RESUME = 0x63f0a50
GOT = {
    0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df490: ("handle_alloc_error", 0x141e251),
    0x64df498: ("handle_error", 0x141e264),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab),
    0x64e5f98: ("grow_one", 0x43bc0c0),
    0x64e5f90: ("grow_one", 0x43bbb80),
}
CALLS = {0x25f9e80: "content..Content$", 0x25fa620: "content..SerializeStruct",
         0x25fa570: "content..SerializeSeq"}
TEXT = {0x5f20f0: "Cancel", 0x5edf4d: "AssetWire", 0x5f14ad: "a", 0x5ed6d3: "Oid", 0x5f14b3: "o"}
DEST = {}
for va, d in ((JSON, 0), (RMP, 18)):
    fields = {68: 0x64df498, 113: 0x64df480, 180: 0x64df480, 330: 0x5f20f0,
              427: 0x5edf4d, 545: 0x5f14ad, 727: 0x5ed6d3, 844: 0x5f14b3,
              890 + d//6: 0x64e5f98, 1049+d: 0x64e5f90, 1166+d: 0x64df480,
              1453+d: 0x25fa620, 1463+d: 0x25fa570, 1471+d: RESUME}
    for dst, offsets in (
        (0x64df490, (1269, 1287, 1305)), (0x64df498, (1323, 1339)),
        (0x25f9e80, (1355, 1374, 1398, 1419, 1440)),
        (0x64df4c0, (1363, 1382, 1406, 1427, 1477, 1483, 1489)),
    ):
        fields.update({k+d: dst for k in offsets})
    DEST[va] = dict(sorted(fields.items()))


def caller(node, va):
    parent, outer, site, offsets = {
        JSON: (0x250d8a0, 0x28c0b10, 0x28c0d99, [141, 168, 299, 414, 527]),
        RMP: (0x250df00, 0x28c1180, 0x28c1429, [141, 168, 313, 428, 553])
    }[va]
    code = node.body(parent)
    key = site - outer
    dispatch = node.body(outer)
    assert dispatch[key] == 0xe8 and pc(dispatch, outer, key+1) == parent
    assert code[185] == 0xe8 and pc(code, parent, 186) == va
    assert code[176:185].hex().endswith("ba150000004c89e1")
    literals = {}
    for k, value in zip(offsets, ("CancelAction", "UnvalidatedCollection", "UnvalidatedVec",
                                  "cancels", "f"), strict=True):
        addr = pc(code, parent, k)
        assert code[k-2] == 0x8d and node.read(addr, len(value)) == value.encode()
        literals[value] = hex(addr)
    return dict(outer=hex(outer), outer_call=hex(site), outer_bytes=dispatch[key:key+5].hex(),
                parent=hex(parent), call=hex(parent+185), block=code[138:190].hex(), literals=literals)


def bindings(im, start, va, rows, local=None):
    code = im.body(start)
    assert [r["offset"] for r in rows] == list(DEST[va])
    out = []
    for r in rows:
        k = r["offset"]
        expected = DEST[va][k]
        dst = pc(code, start, k)
        name = r["symbol"]
        if local is None:
            assert dst == expected
        assert (r["width"], r["addend"]) == (4, -4)
        entry = dict(offset=k, destination=hex(dst))
        if expected in CALLS:
            assert code[k-1] == 0xe8 and r["kind"] == 4 and CALLS[expected] in name
            if local is not None:
                assert local[name] == dst
            entry.update(length=len(im.body(dst)), sha256=digest(im.body(dst)))
        elif expected == RESUME:
            assert code[k-1] == 0xe8 and r["kind"] == 4 and name == "_Unwind_Resume"
            stub = im.read(dst, 6)
            assert stub[:2] == b"\xff\x25"
            slot = pc(stub, dst, 2)
            rels = im.elf.get_section_by_name(".rela.plt")
            syms = im.elf.get_section(rels["sh_link"])
            jump, = [x for x in rels.iter_relocations() if x["r_offset"] == slot]
            assert jump["r_info_type"] == 7 and syms.get_symbol(jump["r_info_sym"]).name == name
            entry.update(jump_slot=hex(slot), import_name=name)
        elif expected in GOT:
            fn, addr = GOT[expected]
            assert r["kind"] == 9 and fn in name
            assert code[k-2:k] == ((b"\x8b\x2d" if va == JSON else b"\x8b\x1d") if k == 180 else b"\xff\x15")
            target = im.relative[dst]
            assert target == (addr if local is None else local[name])
            entry.update(pointee=hex(target), length=len(im.body(target)), sha256=digest(im.body(target)))
        else:
            text = TEXT[expected]
            assert r["kind"] == 2 and code[k-2] == 0x8d and im.read(dst, len(text)) == text.encode()
            if r["const"] is not None:
                assert r["const"] == text
            elif local is not None:
                assert local[name] == dst
            entry.update(literal=text)
        out.append(entry)
    return out


def unwind(im, start):
    frame = im.frames[start]
    c, f = frame["cie"], frame["fde"]
    cie, fde = im.read(c, 32), im.read(f, 84)
    assert cie[:4] == bytes.fromhex("1c000000") and cie[9:14] == b"zPLR\0"
    assert cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19) - 4
    fn = im.relative[slot]
    assert fde[:4] == bytes.fromhex("50000000") and fde[16] == 4
    assert pc(fde, f, 8)-4 == start and f+4-int.from_bytes(fde[4:8], "little") == c
    assert int.from_bytes(fde[12:16], "little") == len(im.body(start))
    assert pc(fde, f, 17)-4 == frame["lsda"]
    # Omitted LPStart, indirect sdata4 type table at +3+97, 93 bytes of call sites.
    lsda = im.read(frame["lsda"], 104)
    assert lsda[:5].hex() == "ff9b61015d" and lsda[98:] == b"\x7f" + bytes(5)
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=fn, personality_sha256=digest(im.body(fn)))


def same_unwind(target, local):
    c, d = (bytes.fromhex(x["cie"]) for x in (target, local))
    assert c[:19]+c[23:] == d[:19]+d[23:]
    f, g = (bytes.fromhex(x["fde"]) for x in (target, local))
    assert f[:4]+f[12:17]+f[21:] == g[:4]+g[12:17]+g[21:]
    assert target["lsda"] == local["lsda"]


def candidates(items):
    return {len(raw): (sym, raw, rows) for sym, raw, rows in items
            if len(raw) > 1000 and "ContentSerializer" in sym and "serialize_newtype_struct" in sym}


def rebuild(node, folder):
    blob, records, helpers = b"", [], {}
    writer = folder / "both"
    im = Image(writer / "pair")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    built = objects(writer)
    combined = candidates(built)
    direct = candidates(objects(folder / "direct"))
    assert sorted(combined) == [1493, 1511] and sorted(direct) == [1491, 1509]
    for va, n in SIZES.items():
        mode = "json_only" if va == JSON else "rmp_only"
        separate = candidates(objects(folder / mode))
        sym, body, rows = combined[n]
        assert list(separate) == [n] and separate[n][1] == body
        other, shorter, fields = direct[n-2]
        control = dict(symbol=other, body=shorter.hex(), grow=[r["offset"] for r in fields
                       if "grow_one" in r["symbol"] and r["kind"] == 4],
                       single=mode, single_symbol=separate[n][0], single_sha256=digest(separate[n][1]))
        start = syms[sym]
        target = node.body(va)
        for r in rows:
            if isinstance(r["const"], bytes):
                r["const"] = r["const"].decode()
            dst = DEST[va][r["offset"]]
            fn = GOT[dst][1] if dst in GOT else dst
            if fn in CALLS or fn in (0x141e251, 0x141e264, 0x1680cab):
                if hex(fn) not in helpers:
                    name, raw, refs = next(x for x in built if x[0] == r["symbol"])
                    minimal = [{k: v for k, v in ref.items() if k != "const"} for ref in refs]
                    helpers[hex(fn)] = dict(symbol=name, body=raw.hex(), fields=minimal,
                                            result=compare(raw, node.body(fn), minimal))
                assert helpers[hex(fn)]["symbol"] == r["symbol"]
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        records.append(dict(start=va, end=va+n, symbol=sym, local_start=start, control=control,
                            target_fde=hex(node.frames[va]["fde"]), unwind=unwind(node, va),
                            local_unwind=unwind(im, start), source_offset=len(blob),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            comparison=compare(body, target, rows), caller=caller(node, va),
                            bindings=bindings(node, va, va, rows),
                            compiled=bindings(im, start, va, rows, syms), relocations=rows))
        blob += body
    return blob, dict(target_sha256=SHA, records=records, helpers=helpers)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    assert [r["start"] for r in doc["records"]] == list(NEW)
    assert len(blob) == sum(SIZES.values())
    linked, symbols = {}, {}
    pos = 0
    for r in doc["records"]:
        va = r["start"]
        n = SIZES[va]
        target, raw = node.body(va), blob[pos:pos+n]
        assert r["caller"] == caller(node, va) and len(target) == n
        assert r["source_offset"] == pos and r["end"] == va+n
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        pos += n
        assert r["target_fde"] == hex(node.frames[va]["fde"]) and r["unwind"] == unwind(node, va)
        same_unwind(r["unwind"], r["local_unwind"])
        rows = r["relocations"]
        assert r["bindings"] == bindings(node, va, va, rows)
        mask = {}
        for row, local in zip(rows, r["compiled"], strict=True):
            k = row["offset"]
            assert k == local["offset"] and raw[k:k+4] == bytes(4)
            dst = DEST[va][k]
            if dst in GOT or dst in CALLS:
                fn = GOT[dst][1] if dst in GOT else dst
                addr = local.get("pointee", local["destination"])
                assert linked.setdefault(fn, addr) == addr
                assert symbols.setdefault(fn, row["symbol"]) == row["symbol"]
            elif dst in TEXT:
                assert TEXT[dst] == local["literal"]
            else:
                assert local["import_name"] == "_Unwind_Resume"
            mask.update({j:k for j in range(k, k+4)})
        assert len(mask) == 4*len(rows)
        result = compare(raw, target, rows)
        assert result == r["comparison"] and result["relocation_qualified"]
        c = r["control"]
        assert c["single_sha256"] == digest(raw) and c["single"] == ("json_only" if va == JSON else "rmp_only")
        short = bytes.fromhex(c["body"])
        assert len(short) == n-2 and len(c["grow"]) == 2
        assert all(short[k-1] == 0xe8 for k in c["grow"])
        for bad in (raw[:-1], raw+b"\0", short):
            try:
                compare(bad, target, rows)
            except ValueError:
                continue
            raise AssertionError("extent mutation accepted")
        for i in range(n):
            bad = bytearray(target)
            bad[i] ^= 1
            assert compare(raw, bad, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                k = mask[i]
                assert pc(bad, va, k) != DEST[va][k]
        print(hex(va), r["target_fde"], NEW[va], result["raw_equal_bytes"], "/", n,
              "raw,", n-len(mask), "fixed,", len(rows), "fields, CFI and LSDA equal")
        print(c["single"], "identical object body,", len(short), "byte direct growth control rejected")
    assert len(set(linked.values())) == len(linked)
    assert {int(k, 16) for k in doc["helpers"]} == set(CALLS) | {0x141e251, 0x141e264, 0x1680cab}
    for key, helper in sorted(doc["helpers"].items()):
        va = int(key, 16)
        assert helper["symbol"] == symbols[va]
        body = bytes.fromhex(helper["body"])
        result = compare(body, node.body(va), helper["fields"])
        assert result == helper["result"] and result["relocation_qualified"]
        print(key, "cross-check only,", len(body), "bytes,", len(helper["fields"]), "fields")
    print("Both caller chains, five inner literals, GOT/PLT, bit flips and extent controls passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    print("RE-005 #3912", SHA)
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
