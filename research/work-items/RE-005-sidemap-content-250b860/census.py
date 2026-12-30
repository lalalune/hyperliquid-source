"""RE-005 #3912. Check SideMap and its by-value token helper offline."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-005-cancel-content-25089b0/census.py"))
Image, SHA, digest, pc, compare, objects, same_unwind, RESUME = (
    base[k] for k in ("Image", "SHA", "digest", "pc", "compare", "objects", "same_unwind", "RESUME")
)
PAIR, TOKEN, OTHER = 0x250b860, 0x25d4db0, 0x2506f40
NEW = {PAIR: "JSON"}
SIZES = {PAIR: 622, TOKEN: 250}
GOT = {**base["GOT"], 0x64df4a0: ("_rjem_sdallocx", 0x635de30)}
CALLS = {TOKEN: "pair5token", 0x25f9e80: "content..Content$", 0x230ca40: "content..Content$",
         0x25fa570: "content..SerializeTuple"}
TEXT = {0x5f149e: "Token", 0x5f174d: "Unvalidated"}
DEST = {
    PAIR: {35: 0x64df480, 84: TOKEN, 184: TOKEN, 238: 0x230ca40, 259: 0x64df4a0,
           399: 0x64df480, 485: 0x64df490, 503: 0x64df498, 516: 0x25fa570,
           524: 0x64df4c0, 558: 0x230ca40, 579: 0x64df4a0, 587: RESUME,
           593: 0x64df4c0, 604: 0x25f9e80, 612: RESUME, 618: 0x64df4c0},
    TOKEN: {21: 0x64df480, 70: 0x5f149e, 97: 0x64df480, 142: 0x5f174d,
            182: 0x64df490, 200: 0x64df490, 213: 0x25f9e80, 221: 0x64df4c0,
            232: 0x25f9e80, 240: RESUME, 246: 0x64df4c0},
}


def callers(node):
    sites = []
    for va, site, dst in ((0x28c8010, 0x28c82f7, PAIR), (0x28c9a60, 0x28c9d47, PAIR),
                          (0x28c66b0, 0x28c6a09, OTHER), (0x28cb4b0, 0x28cb809, OTHER)):
        k = site - va
        code = node.body(va)
        assert code[k] == 0xe8 and pc(code, va, k+1) == dst
        assert code[k-23:k-20].hex() == "488d35" and pc(code, va, k-20) == 0x5ea8db
        assert code[k-8:k-3].hex() == "ba07000000" and node.read(0x5ea8db, 7) == b"SideMap"
        sites.append(dict(start=hex(va), call=hex(site), callee=hex(dst), block=code[k-23:k+5].hex()))
    return sites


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
            assert code[k-2:k] == bytes.fromhex("ff15")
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
    cie, fde = im.read(c, 32), im.read(f, 4 + int.from_bytes(im.read(f, 4), "little"))
    assert cie[:4] == bytes.fromhex("1c000000") and cie[9:14] == b"zPLR\0"
    assert cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19) - 4
    fn = im.relative[slot]
    assert len(fde) in (48, 52, 76) and fde[16] == 4
    assert pc(fde, f, 8)-4 == start and f+4-int.from_bytes(fde[4:8], "little") == c
    assert int.from_bytes(fde[12:16], "little") == len(im.body(start))
    assert pc(fde, f, 17)-4 == frame["lsda"]
    lsda = im.read(frame["lsda"], 64 if len(im.body(start)) == 622 else 40)
    assert lsda[:5].hex() in ("ff9b390132", "ff9b21011d")
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=fn, personality_sha256=digest(im.body(fn)))


def rebuild(node, folder):
    writer = folder / "iter"
    im = Image(writer / "pair")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    built = objects(writer)
    alt = objects(folder / "explicit")
    controls = []
    for profile, items, lengths in (("explicit", alt, (622, 888)), ("iter", built, (856,))):
        for n in lengths:
            sym, raw, rows = next(t for t in items if "serialize_newtype_struct" in t[0] and len(t[1]) == n)
            controls.append(dict(profile=profile, symbol=sym, body=raw.hex(),
                                 fields=rows))
    blob, records = b"", []
    name, = [s for s, raw, _ in built if "serialize_newtype_struct" in s and len(raw) == 622]
    for va, n in SIZES.items():
        sym, raw, rows = next(t for t in built if t[0] == name)
        start = syms[sym]
        for r in rows:
            if isinstance(r["const"], bytes):
                r["const"] = r["const"].decode()
        if va == PAIR:
            name, = {r["symbol"] for r in rows if r["offset"] in (84, 184)}
        target = node.body(va)
        assert len(raw) == n and compare(im.body(start), target, rows)["relocation_qualified"]
        records.append(dict(start=va, end=va+n, symbol=sym, local_start=start,
                            target_fde=hex(node.frames[va]["fde"]), unwind=unwind(node, va),
                            local_unwind=unwind(im, start), source_offset=len(blob),
                            source_body_sha256=digest(raw), target_body_sha256=digest(target),
                            comparison=compare(raw, target, rows), bindings=bindings(node, va, va, rows),
                            compiled=bindings(im, start, va, rows, syms), relocations=rows))
        blob += raw
    return blob, dict(target_sha256=SHA, records=records, callers=callers(node), controls=controls)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and doc["callers"] == callers(node)
    assert [r["start"] for r in doc["records"]] == list(SIZES)
    assert len(blob) == sum(SIZES.values())
    pos, linked = 0, {}
    for r in doc["records"]:
        va = r["start"]
        n = SIZES[va]
        target, raw = node.body(va), blob[pos:pos+n]
        assert len(target) == n and r["source_offset"] == pos and r["end"] == va+n
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        pos += n
        assert r["target_fde"] == hex(node.frames[va]["fde"]) and r["unwind"] == unwind(node, va)
        local_frame = r["local_unwind"].copy()
        if va == TOKEN:
            # Four trailing DW_CFA_nop instructions on the local helper.
            f = bytes.fromhex(local_frame["fde"])
            assert len(f) == 52 and f[-4:] == bytes(4)
            local_frame["fde"] = (bytes.fromhex("2c000000") + f[4:-4]).hex()
        same_unwind(r["unwind"], local_frame)
        rows = r["relocations"]
        assert r["bindings"] == bindings(node, va, va, rows)
        if va == TOKEN:
            assert linked[TOKEN] == (r["symbol"], hex(r["local_start"]))
        mask = {}
        for row, local in zip(rows, r["compiled"], strict=True):
            k = row["offset"]
            assert k == local["offset"] and raw[k:k+4] == bytes(4)
            dst = DEST[va][k]
            item = (row["symbol"], local["destination"])
            assert linked.setdefault(dst, item) == item
            mask.update({j:k for j in range(k, k+4)})
        assert len(mask) == 4*len(rows)
        result = compare(raw, target, rows)
        assert result == r["comparison"] and result["relocation_qualified"]
        for bad in (raw[:-1], raw+b"\0"):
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
        print(hex(va), r["target_fde"], result["raw_equal_bytes"], "/", n,
              "raw,", n-len(mask), "fixed,", len(rows), "fields, CFI and LSDA equal",
              "(prior)" if va == TOKEN else "(candidate)")
    c, first, second = doc["controls"]
    assert len(node.body(OTHER)) == 702
    assert [len(bytes.fromhex(x["body"])) for x in (first, second)] == [888, 856]
    assert len(bytes.fromhex(c["body"])) == 622
    rels = c["fields"]
    ctrl = compare(bytes.fromhex(c["body"]), node.body(PAIR), rels)
    assert ctrl["equal_non_relocation_bytes"] == 413 and ctrl["non_relocation_bytes"] == 554
    print("Explicit 622-byte control rejected, 413/554 fixed. MessagePack 888 and 856 vs 702.")
    print("Four SideMap callers, both token calls, literals, GOT/PLT, bit flips and extent controls passed.")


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
