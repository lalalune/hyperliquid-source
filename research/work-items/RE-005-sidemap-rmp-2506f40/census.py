"""Check the two-unit SideMap build, crediting only the MessagePack extent."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-005-sidemap-content-250b860"
base = runpy.run_path(str(PRIOR / "census.py"))
Image, SHA, digest, pc, compare, objects, same_unwind, RESUME, GOT, CALLS = (
    base[k] for k in ("Image", "SHA", "digest", "pc", "compare", "objects", "same_unwind",
                      "RESUME", "GOT", "CALLS")
)
JSON, RMP, TOKEN = base["PAIR"], base["OTHER"], base["TOKEN"]
NEW = {RMP: "MessagePack"}
DEST = {38: 0x64df480, 86: TOKEN, 230: TOKEN, 318: 0x230ca40, 339: 0x64df4a0,
        486: 0x64df480, 578: 0x64df490, 596: 0x64df498, 607: 0x25fa570,
        615: 0x64df4c0, 638: 0x230ca40, 659: 0x64df4a0, 667: RESUME,
        673: 0x64df4c0, 684: 0x25f9e80, 692: RESUME, 698: 0x64df4c0}


def bindings(im, start, rows, syms=None):
    code = im.body(start)
    assert [r["offset"] for r in rows] == list(DEST)
    out = []
    for r in rows:
        k = r["offset"]
        expected = DEST[k]
        dst = pc(code, start, k)
        name = r["symbol"]
        if syms is None:
            assert dst == expected
        assert (r["width"], r["addend"]) == (4, -4)
        entry = dict(offset=k, destination=hex(dst))
        if expected in GOT:
            fn, addr = GOT[expected]
            assert code[k-2:k] == bytes.fromhex("ff15") and r["kind"] == 9 and fn in name
            target = im.relative[dst]
            assert target == (addr if syms is None else syms[name])
            entry.update(pointee=hex(target), length=len(im.body(target)), sha256=digest(im.body(target)))
        else:
            assert code[k-1] == 0xe8 and r["kind"] == 4
            if expected == RESUME:
                stub = im.read(dst, 6)
                assert name == "_Unwind_Resume" and stub[:2] == bytes.fromhex("ff25")
                slot = pc(stub, dst, 2)
                rels = im.elf.get_section_by_name(".rela.plt")
                tab = im.elf.get_section(rels["sh_link"])
                jump, = [x for x in rels.iter_relocations() if x["r_offset"] == slot]
                assert jump["r_info_type"] == 7 and tab.get_symbol(jump["r_info_sym"]).name == name
                entry.update(jump_slot=hex(slot), import_name=name)
            else:
                assert CALLS[expected] in name
                if syms is not None:
                    assert syms[name] == dst
                entry.update(length=len(im.body(dst)), sha256=digest(im.body(dst)))
        out.append(entry)
    return out


def unwind(im, start):
    frame = im.frames[start]
    c, f = frame["cie"], frame["fde"]
    cie, fde = im.read(c, 32), im.read(f, 84)
    assert cie[9:14] == b"zPLR\0" and cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19)-4
    personality = im.relative[slot]
    assert fde[:4].hex() == "50000000" and fde[16] == 4
    assert pc(fde, f, 8)-4 == start and f+4-int.from_bytes(fde[4:8], "little") == c
    assert int.from_bytes(fde[12:16], "little") == len(im.body(start)) == 702
    assert pc(fde, f, 17)-4 == frame["lsda"]
    table = im.read(frame["lsda"], 64)
    assert table[:5].hex() == "ff9b390133"
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=table.hex(), frame=frame,
                personality_slot=slot, personality=personality, personality_sha256=digest(im.body(personality)))


def rebuild(node, folder):
    writer = folder / "units2"
    im = Image(writer / "pair")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    built = objects(writer)
    pair = {len(raw): (sym, raw, rows) for sym, raw, rows in built
            if "serialize_newtype_struct" in sym and len(raw) > 500}
    assert sorted(pair) == [622, 702]
    name, body, rows = pair[702]
    start = syms[name]
    target = node.body(RMP)
    assert compare(im.body(start), target, rows)["relocation_qualified"]
    names = {r["symbol"] for _, _, fields in pair.values() for r in fields if "pair5token" in r["symbol"]}
    token, = names
    prior = json.loads((PRIOR / "census.json").read_text(encoding="utf-8"))
    cross = []
    for va, (sym, raw, fields) in ((JSON, pair[622]), (TOKEN, next(x for x in built if x[0] == token))):
        saved, = [r for r in prior["records"] if r["start"] == va]
        assert saved["source_body_sha256"] == digest(raw)
        local = syms[sym]
        for field in fields:
            if isinstance(field["const"], bytes):
                field["const"] = field["const"].decode()
        base["bindings"](im, local, va, fields, syms)
        same_unwind(saved["local_unwind"], base["unwind"](im, local))
        cross.append(dict(va=va, symbol=sym, local=local, digest=digest(raw)))
    rec = dict(start=RMP, end=RMP+len(body), symbol=name, local_start=start, source_offset=0,
               target_fde=hex(node.frames[RMP]["fde"]), target_body_sha256=digest(target),
               source_body_sha256=digest(body), comparison=compare(body, target, rows),
               bindings=bindings(node, RMP, rows), compiled=bindings(im, start, rows, syms),
               relocations=rows, unwind=unwind(node, RMP), local_unwind=unwind(im, start))
    return body, dict(target_sha256=SHA, records=[rec], cross=cross, callers=base["callers"](node))


def verify(node, blob, doc):
    prior = json.loads((PRIOR / "census.json").read_text(encoding="utf-8"))
    assert doc["target_sha256"] == SHA == prior["target_sha256"]
    assert doc["callers"] == base["callers"](node)
    r, = doc["records"]
    target = node.body(RMP)
    assert r["start"] == RMP and r["end"] == RMP+702 and len(blob) == len(target) == 702
    assert r["source_offset"] == 0 and r["target_fde"] == hex(node.frames[RMP]["fde"])
    assert r["source_body_sha256"] == digest(blob) and r["target_body_sha256"] == digest(target)
    assert r["unwind"] == unwind(node, RMP)
    same_unwind(r["unwind"], r["local_unwind"])
    rows = r["relocations"]
    assert r["bindings"] == bindings(node, RMP, rows)
    linked, mask = {}, {}
    for row, entry in zip(rows, r["compiled"], strict=True):
        k = row["offset"]
        assert entry["offset"] == k and blob[k:k+4] == bytes(4)
        item = (row["symbol"], int(entry["destination"], 16))
        assert linked.setdefault(DEST[k], item) == item
        mask.update({i:k for i in range(k, k+4)})
    assert len(mask) == 68
    assert [x["va"] for x in doc["cross"]] == [JSON, TOKEN]
    for item, saved in zip(doc["cross"], prior["records"], strict=True):
        assert saved["start"] == item["va"] and saved["source_body_sha256"] == item["digest"]
        if item["va"] == TOKEN:
            assert linked[TOKEN] == (item["symbol"], item["local"])
    result = compare(blob, target, rows)
    assert result == r["comparison"] and result["relocation_qualified"]
    control = bytes.fromhex(prior["controls"][2]["body"])
    assert len(control) == 856
    for bad in (blob[:-1], blob+b"\0", control):
        try:
            compare(bad, target, rows)
        except ValueError:
            continue
        raise AssertionError("extent mutation accepted")
    for i in range(702):
        bad = bytearray(target)
        bad[i] ^= 1
        assert compare(blob, bad, rows)["relocation_qualified"] == (i in mask)
        if i in mask:
            k = mask[i]
            assert pc(bad, RMP, k) != DEST[k]
    print(hex(RMP), r["target_fde"], result["raw_equal_bytes"], "/ 702 raw, 634 fixed, 17 fields, CFI and LSDA equal")
    print("Both SideMap paths, shared token, GOT/PLT, bit flips and extent controls passed.")
    print("Four-unit 856-byte negative rejected. No duplicate JSON or token credit.")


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
