"""RE-005 #3912. Hip3StarProxyOperation::cancel buffered variant writers."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VECTOR = HERE.parent / "RE-005-cancel-content-25089b0"
child = runpy.run_path(str(VECTOR / "census.py"))
Image, SHA, digest, pc, compare, objects, same_unwind = (
    child[k] for k in ("Image", "SHA", "digest", "pc", "compare", "objects", "same_unwind")
)
JSON, RMP = 0x250d8a0, 0x250df00
NEW = {JSON: "JSON", RMP: "MessagePack"}
SIZES = {JSON: 842, RMP: 916}
CALLEE = {JSON: 0x25089b0, RMP: 0x250c230}
MODE = {JSON: "generic", RMP: "direct_flag"}
RESUME = child["RESUME"]
GOT = {**child["GOT"], 0x64df4a0: ("_rjem_sdallocx", 0x635de30)}
CALLS = {**child["CALLS"], **{v: "serialize_newtype_struct" for v in CALLEE.values()}}
TEXT = {0x5f20f6: "CancelAction", 0x5eebc4: "UnvalidatedCollection",
        0x5ef0f4: "UnvalidatedVec", 0x5f15a1: "cancels", 0x5f15a8: "f"}
DEST = {
    JSON: {81: 0x64df480, 141: 0x5f20f6, 168: 0x5eebc4, 186: 0x25089b0,
           227: 0x64df4a0, 243: 0x64df480, 299: 0x5ef0f4, 414: 0x5f15a1,
           527: 0x5f15a8, 608: 0x64df480, 734: 0x64df490, 752: 0x64df490,
           768: 0x64df498, 784: 0x25f9e80, 792: 0x64df4c0, 805: 0x25f9e80,
           818: 0x25fa620, 826: RESUME, 832: 0x64df4c0, 838: 0x64df4c0},
    RMP: {81: 0x64df480, 141: 0x5f20f6, 168: 0x5eebc4, 186: 0x250c230,
          257: 0x64df480, 313: 0x5ef0f4, 428: 0x5f15a1, 553: 0x5f15a8,
          635: 0x64df480, 771: 0x64df4a0, 808: 0x64df490, 826: 0x64df490,
          842: 0x64df498, 860: 0x25f9e80, 873: 0x25fa620, 881: 0x64df4c0,
          887: 0x64df4c0, 898: 0x25f9e80, 906: RESUME, 912: 0x64df4c0},
}


def caller(node, va):
    edge = child["caller"](node, CALLEE[va])
    site = int(edge["outer_call"], 16)
    block = node.read(site - 41, 46)
    assert block[:8].hex() == "4983c6084c893424"
    assert block[22:41].hex() == "ba1600000041b9060000004889dfb903000000"
    for k, text in ((11, b"Hip3StarProxyOperation"), (18, b"cancel")):
        assert node.read(pc(block, site - 41, k), len(text)) == text
    assert block[41] == 0xe8 and pc(block, site - 41, 42) == va
    return dict(chain=edge, variant_block=block.hex())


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
    cie, fde = im.read(c, 32), im.read(f, 84)
    assert cie[:4] == bytes.fromhex("1c000000") and cie[9:14] == b"zPLR\0"
    assert cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19) - 4
    fn = im.relative[slot]
    assert fde[:4] == bytes.fromhex("50000000") and fde[16] == 4
    assert pc(fde, f, 8)-4 == start and f+4-int.from_bytes(fde[4:8], "little") == c
    assert int.from_bytes(fde[12:16], "little") == len(im.body(start))
    assert pc(fde, f, 17)-4 == frame["lsda"]
    # Type table base at +3+53. Include the action, filter and padding.
    lsda = im.read(frame["lsda"], 60)
    assert lsda[:5].hex() == "ff9b35012e" and lsda[51:] == b"\x7f" + bytes(8)
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=fn, personality_sha256=digest(im.body(fn)))


def vector(va):
    target = CALLEE[va]
    doc = json.loads((VECTOR / "census.json").read_text(encoding="utf-8"))
    assert doc["target_sha256"] == SHA
    row, = [r for r in doc["records"] if r["start"] == target]
    pos = row["source_offset"]
    raw = (VECTOR / "bodies.bin").read_bytes()[pos:pos+row["end"]-target]
    assert digest(raw) == row["source_body_sha256"]
    return row, raw


def rebuild(node, folder):
    blob, records = b"", []
    builds = {mode: objects(folder / mode) for mode in MODE.values()}
    for va, n in SIZES.items():
        mode = MODE[va]
        other = "generic" if mode == "direct_flag" else "direct_flag"
        im = Image(folder / mode / "pair")
        syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                if s["st_size"]}

        def variant(profile, size):
            one, = [t for t in builds[profile] if "ContentSerializer" in t[0]
                    and "serialize_newtype_variant" in t[0] and len(t[1]) == size]
            return one

        sym, raw, rows = variant(mode, n)
        alt, bad, refs = variant(other, 842 if va == JSON else 1150)
        control = dict(mode=other, symbol=alt, body=bad.hex(), offsets=[r["offset"] for r in refs])
        start = syms[sym]
        for r in rows:
            if isinstance(r["const"], bytes):
                r["const"] = r["const"].decode()
        call, = [r for r in rows if r["offset"] == 186]
        name, nested, fields = next(t for t in builds[mode] if t[0] == call["symbol"])
        prior, data = vector(va)
        assert nested == data and [f["offset"] for f in fields] == list(child["DEST"][CALLEE[va]])
        child_start = syms[name]
        assert pc(im.body(start), start, 186) == child_start
        for field in fields:
            if isinstance(field["const"], bytes):
                field["const"] = field["const"].decode()
        child["bindings"](im, child_start, CALLEE[va], fields, syms)
        same_unwind(prior["unwind"], child["unwind"](im, child_start))
        target = node.body(va)
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        records.append(dict(start=va, end=va+n, mode=mode, symbol=sym, local_start=start,
                            target_fde=hex(node.frames[va]["fde"]), unwind=unwind(node, va),
                            local_unwind=unwind(im, start), source_offset=len(blob),
                            source_body_sha256=digest(raw), target_body_sha256=digest(target),
                            comparison=compare(raw, target, rows), caller=caller(node, va),
                            bindings=bindings(node, va, va, rows), control=control,
                            vector=dict(start=child_start, symbol=name, sha256=digest(nested)),
                            compiled=bindings(im, start, va, rows, syms), relocations=rows))
        blob += raw
    return blob, dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    assert [r["start"] for r in doc["records"]] == list(NEW)
    assert len(blob) == sum(SIZES.values())
    pos = 0
    for r in doc["records"]:
        va = r["start"]
        n = SIZES[va]
        target, raw = node.body(va), blob[pos:pos+n]
        assert r["caller"] == caller(node, va) and len(target) == n
        assert r["source_offset"] == pos and r["end"] == va+n and r["mode"] == MODE[va]
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        pos += n
        assert r["target_fde"] == hex(node.frames[va]["fde"]) and r["unwind"] == unwind(node, va)
        same_unwind(r["unwind"], r["local_unwind"])
        rows = r["relocations"]
        assert r["bindings"] == bindings(node, va, va, rows)
        prior, data = vector(va)
        assert r["vector"]["sha256"] == digest(data)
        assert compare(data, node.body(CALLEE[va]), prior["relocations"]) == prior["comparison"]
        mask, linked = {}, {}
        for row, local in zip(rows, r["compiled"], strict=True):
            k = row["offset"]
            assert k == local["offset"] and raw[k:k+4] == bytes(4)
            dst = DEST[va][k]
            item = (row["symbol"], local["destination"])
            assert linked.setdefault(dst, item) == item
            if k == 186:
                assert item == (r["vector"]["symbol"], hex(r["vector"]["start"]))
            mask.update({j:k for j in range(k, k+4)})
        assert len(mask) == 4*len(rows)
        result = compare(raw, target, rows)
        assert result == r["comparison"] and result["relocation_qualified"]
        c = r["control"]
        alternative = bytes.fromhex(c["body"])
        wrong = [raw[:-1], raw+b"\0"]
        if va == JSON:
            assert c["offsets"] == list(DEST[va])
            delta = compare(alternative, target, rows)["non_relocation_difference_offsets"]
            assert delta == [472, 473, 474, 476, 477, 478]
            print("Direct flag JSON control rejected at", delta)
        else:
            assert len(alternative) == 1150
            wrong.append(alternative)
            print("Generic flag MessagePack control rejected at length 1150")
        for bad in wrong:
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
    print("Variant 3, both vector edges, literals, GOT/PLT, bit flips and extent controls passed.")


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
