"""RE-005 #3912. Pretty JSON BTreeSet<u32>, static ELF comparison only."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-asset-sequence-"
TARGETS = {0x45F8DB0: ("collect_seq", 0x46D7F20)}
LENGTHS = {"collect_seq": 1378}


def layout(name):
    assert name == "collect_seq"
    calls = {275: ("panic_const_sub_overflow", 0x1681e40),
             1029: ("panic_const_add_overflow", 0x1681da0)}
    for k in (215, 388, 1210):
        calls[k] = ("btree..map..Iter", 0x37c7d20)
    for k in (601, 1144):
        calls[k] = ("digits", 0x46ef430)
    for k in (334, 526, 667, 703, 830, 905, 941, 974, 1007, 1263, 1299, 1332, 1365):
        calls[k] = ("do_reserve_and_handle", 0x43bd910)
    return calls, {269: 0x6493890, 1023: 0x6493860}, {275: 0x64df848, 1029: 0x64df520}, {
        239: (362, 488, 792), 1103: (1187,)}


def caller(node, va):
    _, site = TARGETS[va]
    base = 0x46d7e00
    data = node.body(base)
    assert site == base + 288 and data[288] == 0xe8 and pc(data, base, 289) == va
    assert data[293:298].hex() == "41c6472001"
    key = pc(data, base, 205)
    assert node.read(key, 6) == b"assets"
    assert data[237:241].hex() == "4883c318"
    return dict(site=hex(site), assets=hex(key), block_hex=data[202:298].hex(),
                payload_hash=digest(data))


def compiled_caller(im, va):
    sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if "to_vec_pretty" in s.name and s["st_size"]]
    base = sym["st_value"]
    body = im.body(base)
    i, = [i for i, b in enumerate(body[:-4]) if b == 0xe8 and pc(body, base, i+1) == va]
    assert body[i+5:i+8].hex() == "4885c0"
    assert body[i-74:i-71].hex() == "488d35"
    key = pc(body, base, i-71)
    assert im.read(key, 6) == b"assets" and body[i-64:i-59].hex() == "ba06000000"
    assert body[i-10:i-6].hex() == "4983c620"
    return dict(site=hex(base+i), assets=hex(key), block_hex=body[i-74:i+19].hex())


def bindings(image, start, rows, name, target):
    body = image.body(start)
    calls, locations, slots, copies = layout(name)
    assert [r["offset"] for r in rows] == sorted([*calls, *locations, *copies])
    refs = []
    for r in rows:
        k = r["offset"]
        assert r["width"] == 4 and r["addend"] == -4
        dst = pc(body, start, k)
        ref = dict(offset=k, target=hex(dst))
        if k in locations:
            assert r["kind"] == 2 and (not target or dst == locations[k])
            length = int.from_bytes(image.read(dst+8, 8), "little")
            path = image.read(image.relative[dst], length)
            line, col = (1989 if k == 269 else 1979) + (0 if target else 8), 9
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
        elif k in copies:
            assert r["kind"] == 9 and r["symbol"] == "memcpy"
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            assert body[k-3:k].hex() == "4c8b35"
            assert all(body[i:i+3].hex() == "41ffd6" for i in copies[k])
            ref.update(external="memcpy", kind="GLOB_DAT", indirect_calls=list(copies[k]))
        else:
            helper, expected = calls[k]
            if k in slots:
                assert r["kind"] == 9 and body[k-2:k] == bytes.fromhex("ff15")
                assert not target or dst == slots[k]
                dst = image.relative[dst]
                ref.update(got_target=hex(dst))
            else:
                assert r["kind"] == 4 and body[k-1] == 0xe8
            assert helper in r["symbol"] and (not target or dst == expected)
            ref.update(helper=helper, length=len(image.body(dst)), sha256=digest(image.body(dst)),
                       fde=hex(image.frames[dst]["fde"]), lsda=image.frames[dst]["lsda"])
        refs.append(ref)
    return refs


def candidate(folder, name):
    image = Image(folder / "tagged_arm_rmp")
    sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if name in s.name and s["st_size"] == LENGTHS[name]]
    section = ".text." + sym.name
    obj, = [arms.ELFFile(arms.BytesIO(o.read_bytes())) for o in folder.glob("tagged_arm_rmp.tagged_arm_rmp.*.rcgu.o")
            if (section + "\0").encode() in o.read_bytes()]
    raw = obj.get_section_by_name(section).data()
    assert len(raw) == sym["st_size"] == len(image.body(sym["st_value"]))
    tab = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(tab["sh_link"])
    rows = []
    for r in tab.iter_relocations():
        ref = symbols.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                         addend=r["r_addend"], symbol=label))
    return image, sym["st_value"], sym.name, raw, rows


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "outer/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "inner", name)
        target = node.body(va)
        assert len(raw) == len(target) == LENGTHS[name]
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
        refs = bindings(node, va, rows, name, True)
        linked = bindings(im, start, rows, name, False)
        # Compare GOT destinations as functions, keeping slot VAs in the bindings.
        helpers = arms.helper_checks(folder, "inner", node, [
            dict(r, target=r.get("got_target", r["target"]), compiled_length=src.get("length"))
            for r, src in zip(refs, linked, strict=True)], rows)
        for ref, src, row in zip(refs, linked, rows):
            if "helper" not in ref:
                continue
            h = helpers[row["symbol"].removeprefix(".text.")]
            dst = int(ref.get("got_target", ref["target"]), 16)
            addr = int(src.get("got_target", src["target"]), 16)
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if name in s.name and s["st_size"] == LENGTHS[name]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == len(target)
        offsets = compare(control, target, rows)["non_relocation_difference_offsets"]
        assert offsets and all(111 <= k <= 129 for k in offsets), offsets
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), compiled_caller=compiled_caller(im, start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(writer="outer", offsets=offsets, sequence=control[111:130].hex(),
                                         length=len(control), sha256=digest(control))))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == sum(LENGTHS.values())
    assert [r["start"] for r in doc["records"]] == list(TARGETS)
    offset = 0
    for r in doc["records"]:
        va = r["start"]
        target, rows = node.body(va), r["relocations"]
        assert r["end"] == va + len(target) == va + LENGTHS[r["name"]] and r["source_offset"] == offset
        raw = blob[offset:offset+len(target)]
        offset += len(target)
        assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
        assert node.unwind(va) == r["unwind"] and r["target_fde"] == hex(node.frames[va]["fde"])
        assert caller(node, va) == r["caller"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[0].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            if h["target_length"] == h["compiled_length"]:
                expected = [276, 277] if dst == 0x46ef430 else []
                assert h["non_reloc_diffs"] == h["linked_diffs"] == expected
                if "unwind" in h:
                    assert h["unwind"] == h["compiled_unwind"]
            else:
                expected = {0x37c7d20: (439, 471), 0x43bd910: (298, 142)}
                assert (h["compiled_length"], h["target_length"]) == expected[dst]
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"]
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        mask = {x["offset"] + j for x in rows for j in range(4)}
        for j in range(len(raw)):
            damaged = bytearray(target)
            damaged[j] ^= 1
            assert compare(raw, damaged, rows)["relocation_qualified"] == (j in mask)
            if j in mask:
                k, = [x["offset"] for x in rows if x["offset"] <= j < x["offset"] + 4]
                assert pc(damaged, va, k) != pc(target, va, k)
        try:
            compare(raw[:-1], target, rows)
        except ValueError:
            pass
        else:
            raise AssertionError("short extent accepted")
        print(hex(va), r["name"], m["raw_equal_bytes"], "/", len(raw), "raw,",
              m["equal_non_relocation_bytes"], "/", len(raw)-len(mask),
              "outside relocations, CFI equal. One bit flipped per byte. Truncation rejected.")
        print("Writer control", r["control"])
        c = r["control"]
        assert c["writer"] == "outer" and c["length"] == len(target)
        assert target[111:115].hex() == "498b5d00"
        assert len(c["offsets"]) == 13
        assert c["offsets"] == [111+i for i, (x, y) in enumerate(
            zip(target[111:130], bytes.fromhex(c["sequence"]), strict=True)) if x != y]
        for dst, src in zip(r["bindings"], r["compiled_bindings"]):
            if "length" in dst:
                print(dst["target"], dst.get("helper", "GOT"), src["length"], dst["length"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Pretty JSON collect_seq for assets ({hex(va)})",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde collect_seq specialization, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, BTreeSet of u32, inlined sequence operations. Direct helper length gaps listed in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
