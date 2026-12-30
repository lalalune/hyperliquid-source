"""RE-005 #3912. ELF and object replay for two JSON Action readers."""
import argparse
from io import BytesIO
import struct
from collections import Counter
import importlib.util
import json
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
spec = importlib.util.spec_from_file_location("decoder", PACKETS / "RE-010-alt-action-deserializers/rebuild.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
base = runpy.run_path(str(PACKETS / "RE-005-i3912-multisig-owned-rmp/check.py"))
U, D, OBJ = (base[k] for k in ("U", "D", "OBJ"))
image = R.Image(R.NODE.read_bytes())
frames = U.Frames(D.read_target(D.NODE.read_bytes()))


def data_refs(folder, name, offsets):
    # Follow object relocations even when the data symbol lives in another CGU.
    syms = {}
    for path in sorted(folder.glob("*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4] != b'\x7fELF':
            continue
        elf = ELFFile(BytesIO(raw))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name and sym["st_shndx"] != "SHN_UNDEF" and sym["st_info"]["bind"] != "STB_LOCAL":
                syms[sym.name] = (elf, sym)
            if sym.name == name and sym["st_shndx"] != "SHN_UNDEF":
                root = elf, sym

    def follow(elf, sym, off):
        sec = elf.get_section(sym["st_shndx"])
        rel, = [r for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                if r["r_offset"] == sym["st_value"] + off]
        dest = elf.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        return dest, rel["r_info_type"], rel["r_addend"]

    out = {}
    for off in offsets:
        elf, sym = root
        obj, kind, add = follow(elf, sym, off)
        assert kind == 2 and add == -4
        if obj["st_shndx"] == "SHN_UNDEF":
            elf, obj = syms[obj.name]
        sec = elf.get_section(obj["st_shndx"])
        start = obj["st_value"]
        raw = sec.data()[start:][:obj["st_size"] or sec.data_size]
        if len(raw) == 24:
            path, kind, add = follow(elf, obj, 0)
            assert kind == 1
            length, line, col = struct.unpack_from('<QII', raw, 8)
            at = path["st_value"] + add
            text = elf.get_section(path["st_shndx"]).data()[at:at+length]
            out[str(off)] = [raw.hex(), text.decode(), line, col]
        else:
            func, kind, add = follow(elf, obj, 24)
            assert kind == 1 and add == 0
            out[str(off)] = [raw.hex(), func.name]
    return out


# Size, build, jump tables, Expected vtable, io error cleanup, callers.
CASES = {
    0x36bf4f0: (11072, "upper", 0x79a7fc, 0x6472b48, 0x36db3e0,
                {0x3fd7b40: [0x3fd7faa, 0x3fd85e2]}),
    0x2bd34f0: (11126, "ref", 0x609a2c, 0x642af38, 0x2c96c90,
                {0x1d77ef0: [0x1d77f3e], 0x1f5ab90: [0x1f5affa, 0x1f5b628]}),
}
GOT = {0x64df4a0: ("_rjem_sdallocx", 0x635de30), 0x64df508: ("memcpy", None),
       0x64e08f8: ("parse_str", 0x5c56b60), 0x64e0900: ("invalid_type", 0x5c54bd0),
       0x64df520: ("panic_const_add_overflow", 0x1681da0), 0x64df848: ("panic_const_sub_overflow", 0x1681e40),
       0x64df4c0: ("panic_in_cleanup", 0x1680cab)}


def action(folder):
    row, = [z for z in R.read_objects(folder) if "..Action$GT$11deserialize" in z[0] and len(z[1]) > 10000]
    return row


def collect(root):
    _, neg, refs = action(root / "lower")
    neg_calls = [q["offset"] for q, (k, v) in refs if k == "symbol" and "io..error" in v]
    accepted, details = {}, {}
    for a, (size, mode, table, vt, drop, _) in CASES.items():
        folder = root / mode
        name, b, fields = action(folder)
        assert len(b) == size
        accepted[a] = ((name, b, fields), "literals")
        funcs = {}
        for path in sorted(folder.glob("*.rcgu.o")):
            if path.read_bytes()[:4] != b"\x7fELF":
                continue
            for s, x, y in R.read_object(path)[0]:
                funcs.setdefault(s, []).append((x, y, path))
        (_, _, path), = funcs[name]
        (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(path.read_bytes()), {size})
                                       if z[0] == name]
        assert raw == b and lsda
        data = data_refs(folder, name, [q["offset"] for q, (k, _) in fields if k == "data"])
        calls = {}
        for q, (k, v) in fields:
            at = q["offset"]
            dest = image.operand(a, at)
            if dest == vt:
                v = data[str(at)][1]
                data[str(at)][1] = R.short(v)
                dest = image.pointers[vt+24]
            elif k != "symbol" or v == "_Unwind_Resume":
                continue
            elif q["kind"] == 9:
                if dest not in (0x64e08f8, 0x64e0900):
                    continue
                dest = image.pointers[dest]
            (x, ops, _), = funcs[v]
            t = image.body(dest)
            c = dict(dest=dest, name=R.short(v), source=R.digest(x), target=R.digest(t), size=len(x), extent=len(t))
            if len(x) == len(t):
                m = R.compare(x, t, [r for r, _ in ops])
                c["fixed_differences"] = len(m["non_relocation_difference_offsets"])
                if m["relocation_qualified"]:
                    checked = [R.refers(image, dest, r["offset"], ref) for r, ref in ops]
                    c["bad_data"] = checked.count(False)
                    c["checked_data"] = checked.count(True)
            if dest in (drop, image.pointers[vt+24], 0x5c56b60, 0x5c54bd0):
                c.update(body=x.hex(), fields=[r for r, _ in ops],
                         refs=[[kind, R.short(value) if kind == "symbol" else value] for _, (kind, value) in ops])
            calls[str(at)] = c
        details[hex(a)] = dict(fde=frames.get(a)["fde"], cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(),
                               target=R.digest(image.body(a)), calls=calls, data=data,
                               result=R.compare(b, image.body(a), [q for q, _ in fields]))
        if mode == "upper":
            child = 0x3952980
            visitor, = [v for q, (k, v) in fields if q["offset"] == 663 and k == "symbol"]
            sym, text, ops = next(z for z in R.read_objects(folder) if z[0] == visitor)
            accepted[child] = ((sym, text, ops), a)
            (_, _, file), = funcs[sym]
            (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(file.read_bytes()), {len(text)})
                                           if z[0] == sym]
            assert text == raw and lsda
            edges = {}
            for q, (kind, target) in ops:
                if kind != "symbol":
                    continue
                pc = q["offset"]
                dest = image.operand(child, pc)
                if q["kind"] == 9:
                    dest = image.pointers[dest]
                if dest == 0x63f0a50:
                    continue
                t = image.body(dest)
                row = dict(dest=dest, extent=len(t), target=R.digest(t), name=R.short(target))
                if len(funcs.get(target, [])) == 1:
                    (x, rels, _), = funcs[target]
                    row.update(size=len(x), source=R.digest(x))
                    if len(x) == len(t):
                        m = R.compare(x, t, [q for q, _ in rels])
                        row["fixed_differences"] = len(m["non_relocation_difference_offsets"])
                edges[str(pc)] = row
            details[hex(child)] = dict(fde=frames.get(child)["fde"], cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(),
                data=data_refs(folder, sym, [q["offset"] for q, (k, _) in ops if k == "data"]),
                target=R.digest(image.body(child)), calls=edges,
                result=R.compare(text, image.body(child), [q for q, _ in ops]))
    records, blob = R.records(image, accepted, b"")
    return dict(R.pack(records), details=details, negative=dict(size=len(neg), sha256=R.digest(neg), body=neg.hex(),
                sites=[[i, neg[i-6:i].hex()] for i in neg_calls])), blob


def check_map(record, row, blob):
    a = 0x3952980
    assert record["source_body_sha256"] == "5f987219fe459ad10bee37af94160c30390614526db3894f6799e630431bff8a"
    assert record["basis"] == 0x36bf4f0 and image.operand(record["basis"], 663) == a
    assert "TaggedContentVisitor" in record["symbol"] and "visit_map" in record["symbol"]
    b = blob[record["source_offset"]:][:1359]
    fr = frames.get(a)
    assert fr["size"] == 1359 and row["fde"] == fr["fde"] == 0x122a7e0
    assert row["target"] == R.digest(image.body(a)) and len(row["lsda"]) == 272
    assert U.compare(fr, frames.read, *(bytes.fromhex(row[k]) for k in ("cie", "cfi", "lsda"))) == 0
    fields = record["relocations"]
    assert Counter(q["kind"] for q in fields) == {2: 6, 4: 20, 9: 9}
    m = R.compare(b, image.body(a), fields)
    assert m == row["result"] and m["relocation_qualified"] and m["non_relocation_bytes"] == 1219
    stats = Counter()
    for q, (k, v) in zip(fields, record["refers"], strict=True):
        off = q["offset"]
        dst = image.operand(a, off)
        assert q["width"] == 4 and q["addend"] == -4
        if k == "data":
            raw, path, line, col = row["data"][str(off)]
            assert dst == 0x647dd08 and (line, col) == (570, 9)
            assert image.at(dst, 24).hex() == raw and image.at(image.pointers[dst], len(path)) == path.encode()
            continue
        if k == "bytes":
            assert R.refers(image, a, off, (k, v))
            continue
        assert k == "symbol"
        if q["kind"] == 9:
            if off == 611:
                assert "grow_one" in v and dst == 0x64e13b8 and image.pointers[dst] == 0x16a06c0
                assert b[609:611] == b"\xff\x15"
            else:
                token, target = GOT[dst]
                assert token in v and image.pointers[dst] == target
            dst = image.pointers[dst]
        elif q["kind"] == 4:
            assert b[off-1] == 0xe8
            if dst == 0x63f0a50:
                assert v == "_Unwind_Resume"
                continue
        else:
            assert "Display" in v and dst == 0x46dd7f0
        edge = row["calls"][str(off)]
        assert edge["dest"] == dst and edge["name"] == v and edge["extent"] == len(image.body(dst))
        assert edge["target"] == R.digest(image.body(dst))
        stats["unresolved" if "size" not in edge else "size gap" if edge["size"] != edge["extent"]
              else "text gap" if edge["fixed_differences"] else "fixed match"] += 1
    bad = bytearray(b)
    bad[609] = 0xe8
    assert not R.compare(bad, image.body(a), fields)["relocation_qualified"]
    print(hex(a), "visit_map raw", m["raw_equal_bytes"], "fixed 1219, CFI equal, LSDA 136", dict(stats))


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 23557
    records = R.unpack(doc)
    print(R.SHA, R.measure(image, records, blob))
    assert {r["start"] for r in records} == CASES.keys() | {0x3952980} and len(records) == 3 and not R.reused(records)
    neg = bytes.fromhex(doc["negative"]["body"])
    assert doc["negative"]["size"] == len(neg) == 11122 and R.digest(neg) == doc["negative"]["sha256"]
    assert all(neg[i-6:i].hex() == val for i, val in doc["negative"]["sites"])
    assert doc["negative"]["sites"] == [[434, "498b7c2408e8"], [1063, "498b7c2408e8"]]
    with R.NODE.open("rb") as f:
        elf = ELFFile(f)
        for sec, slot, sym, kind in [(".rela.dyn", 0x64df508, "memcpy", 6), (".rela.plt", 0x64ee178, "_Unwind_Resume", 7)]:
            rel, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == slot]
            assert rel["r_info_type"] == kind and elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == sym
    assert image.at(0x63f0a50, 2) == b"\xff\x25" and image.operand(0x63f0a50, 2) == 0x64ee178
    for r in records:
        a = r["start"]
        if a == 0x3952980:
            check_map(r, doc["details"][hex(a)], blob)
            continue
        size, mode, table, vt, drop, callers = CASES[a]
        b = blob[r["source_offset"]:][:size]
        t, row, fr = image.body(a), doc["details"][hex(a)], frames.get(a)
        assert "..Action$GT$11deserialize" in r["symbol"] and row["target"] == R.digest(t)
        for caller, pcs in callers.items():
            for pc in pcs:
                assert caller < pc < image.ends[caller]-4 and image.at(pc, 1) == b"\xe8" and image.operand(pc, 1) == a
        assert fr["size"] == size and row["fde"] == fr["fde"]
        assert U.compare(fr, frames.read, *(bytes.fromhex(row[key]) for key in ("cie", "cfi", "lsda"))) == 0
        fields = r["relocations"]
        assert Counter(q["kind"] for q in fields) == {2: 186 if mode == "upper" else 190, 4: 111, 9: 19}
        result = R.compare(b, t, fields)
        assert result == row["result"] and result["relocation_qualified"]
        print(hex(a), hex(fr["fde"]), size, "raw", result["raw_equal_bytes"], "fixed",
              result["equal_non_relocation_bytes"], "CFI equal, LSDA", len(row["lsda"])//2)
        totals, tables, io = Counter(), [], []
        for q, (k, v) in zip(fields, r["refers"], strict=True):
            off = q["offset"]
            dst = image.operand(a, off)
            assert q["width"] == 4 and q["addend"] == (128 if k == "table" and dst == table+132 else -4)
            if q["kind"] == 2 and k != "data":
                assert R.refers(image, a, off, (k, v))
                if k == "table":
                    tables.append((dst, v))
                    wrong = v.copy()
                    wrong[0], wrong[1] = v[1], v[0]
                    assert not R.refers(image, a, off, (k, wrong))
                elif k == "bytes" and v == b"type".hex():
                    assert not R.refers(image, a, off, (k, b"Type".hex()))
                continue
            if k == "data":
                raw, v, *position = row["data"][str(off)]
                assert image.at(dst, len(raw)//2).hex() == raw
                if position:
                    assert struct.unpack_from("<QII", bytes.fromhex(raw), 8) == (len(v), *position)
                    assert image.at(image.pointers[dst], len(v)) == v.encode()
                    assert image.at(image.pointers[dst], len(v)) != v.upper().encode()
                    totals["Location"] += 1
                    continue
                assert dst == vt and len(raw) == 64 and "Expected$GT$3fmt" in v
                dst = image.pointers[dst+24]
                category = "vtable"
            elif q["kind"] == 9:
                token, target = GOT[dst]
                assert token in v and image.pointers.get(dst) == target and b[off-2:off] == b"\xff\x15"
                if dst not in (0x64e08f8, 0x64e0900):
                    totals["other GOT"] += 1
                    continue
                dst, category = target, "serde_json GOT"
            else:
                assert k == "symbol" and b[off-1] == 0xe8
                if v == "_Unwind_Resume":
                    assert dst == 0x63f0a50
                    totals["PLT"] += 1
                    continue
                if dst == drop:
                    io.append(off)
                category = "direct"
            c = row["calls"][str(off)]
            assert c["name"] == v and c["dest"] == dst
            assert c["extent"] == len(image.body(dst)) and c["target"] == R.digest(image.body(dst))
            if "body" in c:
                x = bytes.fromhex(c["body"])
                assert R.digest(x) == c["source"] and len(x) == c["size"]
                if len(x) == c["extent"]:
                    m = R.compare(x, image.body(dst), c["fields"])
                    assert len(m["non_relocation_difference_offsets"]) == c["fixed_differences"]
                if dst == drop:
                    assert c["fixed_differences"] == 0
                    assert c["refs"] == [["symbol", "_rjem_sdallocx"]]*4 + [["symbol", "_Unwind_Resume"]]
                    assert [image.operand(dst, op["offset"]) for op in c["fields"]] == [0x64df4a0]*4 + [0x63f0a50]
                    prefix = "498b7c2408e8" if mode == "upper" else "4c89e74883c708e8"
                    assert b[:off].endswith(bytes.fromhex(prefix))
                if category == "vtable":
                    assert x == image.body(dst) and len(x) == 24 and not c["fields"]
                print(hex(dst), category, c["size"], "vs", c["extent"], "fixed differences", c.get("fixed_differences"))
            if c["size"] != c["extent"]:
                totals[category+" size gap"] += 1
            elif c["fixed_differences"] or c["bad_data"]:
                totals[category+" code or data gap"] += 1
            else:
                totals[category+" qualified"] += 1
        assert totals["PLT"] == 2 and totals["Location"] == 5 and totals["other GOT"] == 17
        assert len(row["calls"]) == 112 and len(row["data"]) == 6
        assert io == ([434, 1063] if mode == "upper" else [436, 1067])
        assert len(tables) == 2 and tables[0][0] == table and tables[1][0] == table+132
        first, second = tables[0][1], tables[1][1]
        assert len(first) == 125 and len(second) == 92 and [n+132 for n in first[33:]] == second
        assert all(0 <= n < size for n in first[:33]+second)
        for i in (0, io[0]-2, second[27], size-6):
            bad = bytearray(b)
            bad[i] ^= 1
            assert not R.compare(bad, t, fields)["relocation_qualified"]
        assert not U.same_text(b[:-1], bytes(size), t)
        print(dict(totals), "33+92 entries, extent, code, case and table controls passed")
def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-json-action-reader-"
    # 0x3952980 already has a foundation registry entry. It is comparison evidence only.
    readers = [r for r in R.unpack(doc) if r["start"] in CASES]
    assert R.register(image, readers) == (2, 22198)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, metavar="BUILD")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc)
