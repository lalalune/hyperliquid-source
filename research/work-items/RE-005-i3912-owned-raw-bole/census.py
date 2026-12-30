"""RE-005 #3912. Two owned MessagePack arms and their actual direct callees."""
import argparse
import importlib.util
from io import BytesIO
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "gov", ROOT / "research/work-items/RE-005-i3912-owned-gov/census.py")
gov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gov)
arms = gov.arms
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare
WINDOW_PREFIX = "node115-aw-owned-raw-bole-"
arms.SPECS = {
    0x44b0c90: ("EvmRawTx", "evmRawTx", 0x36b5b74, 402, "18", "Unvalidated"),
    0x46d9270: ("Bole", "borrowLend", 0x36b664b, 847, "18", ""),
}
arms.CALLS = {
    0x41c6610: "write_str", 0x43bd910: "do_reserve_and_handle",
    0x41a1c10: "serialize_newtype_struct", 0x3d4ebc0: "BoleOperation",
    0x3d51450: "write_uint", 0x41997b0: "serialize_none",
}
NEWTYPE, UINT = 0x41a1c10, 0x3d51450


def helper(node, image, dst, src, raw, rels):
    target = node.body(dst)
    entry = dict(target_fde=hex(node.frames[dst]["fde"]), length=len(raw),
                 target_lsda=node.frames[dst]["lsda"], compiled_lsda=image.frames[src]["lsda"],
                 target_length=len(target), target_sha256=digest(target),
                 object_sha256=digest(raw), relocations=rels)
    if dst == UINT:
        assert (len(raw), len(target)) == (926, 901)
        return entry
    comparison = compare(raw, target, rels)
    entry.update(comparison=comparison)
    if dst == NEWTYPE:
        assert len(raw) == 457 and not comparison["relocation_qualified"]
        assert not compare(image.body(src), target, rels)["relocation_qualified"]
        entry.update(target_branch=target[53:77].hex(), compiled_branch=raw[53:77].hex())
        return entry
    assert comparison["relocation_qualified"]
    assert compare(image.body(src), target, rels)["relocation_qualified"]
    assert image.unwind(src) == node.unwind(dst)
    # The four BoleOperation cases use signed table-relative displacements.
    if dst == 0x3d4ebc0:
        assert rels[0]["offset"] == 13
        def table(im, base):
            va = pc(im.body(base), base, 13)
            data = im.read(va, 16)
            offsets = [va - base + int.from_bytes(data[i:i+4], "little", signed=True)
                       for i in range(0, 16, 4)]
            return dict(va=hex(va), data=data.hex(), offsets=offsets)
        a, b = table(node, dst), table(image, src)
        assert a["va"] == "0x7bca28" and a["offsets"] == b["offsets"]
        assert len(set(a["offsets"])) == 4 and all(0 <= n < len(raw) for n in a["offsets"])
        entry.update(target_table=a, compiled_table=b)
        rels = rels[1:]
    entry.update(unwind=node.unwind(dst), edges=gov.edges(node, image, dst, src, rels))
    return entry


def callees(node, image, folder, wanted):
    checks = {}
    for obj in sorted(folder.glob("*.o")):
        data = obj.read_bytes()
        if not any(s.encode() in data for s in wanted):
            continue
        elf = ELFFile(BytesIO(data))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or sym.name not in wanted:
                continue
            src, dst = wanted[sym.name]
            start, size = sym["st_value"], sym["st_size"]
            if size != len(image.body(src)):
                continue
            sec = elf.get_section(sym["st_shndx"])
            raw = sec.data()[start:start+size]
            tab = elf.get_section_by_name(".rela" + sec.name)
            rels = [dict(offset=r["r_offset"]-start, width=4, kind=r["r_info_type"],
                         addend=r["r_addend"]) for r in tab.iter_relocations()
                    if start <= r["r_offset"] < start+size]
            assert all(r["kind"] in (2, 4, 9) and r["addend"] == -4 for r in rels)
            if not compare(raw, image.body(src), rels)["relocation_qualified"]:
                continue
            result = helper(node, image, dst, src, raw, rels)
            result.update(symbol=sym.name, linked=hex(src))
            assert checks.setdefault(hex(dst), result) == result
    assert set(checks) == set(map(hex, arms.CALLS))
    return checks


def rebuild(node, folder, send):
    records, blob, controls, wanted = [], bytearray(), {}, {}
    for va, (name, tag, _, size, mode, _) in arms.SPECS.items():
        selector = "..bole..Bole" if name == "Bole" else name
        image, start, symbol, raw, rows = arms.candidate(folder, selector)
        target = node.body(va)
        assert len(raw) == len(target) == size
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(image.body(start), target, rows)["relocation_qualified"]
        assert image.unwind(start) == node.unwind(va)
        refs = arms.bindings(node, va, rows, image, start)
        for ref, row in zip(refs, rows):
            if "helper" in ref:
                key = row["symbol"].removeprefix(".text.")
                pair = (pc(image.body(start), start, row["offset"]), int(ref["target"], 16))
                assert wanted.setdefault(key, pair) == pair
        records.append(dict(start=va, end=va+size, name=name, tag=tag, profile=mode,
                            symbol=symbol, source_offset=len(blob), source_body_sha256=digest(raw),
                            target_body_sha256=digest(target), target_fde=hex(node.frames[va]["fde"]),
                            caller=arms.caller(node, va), unwind=node.unwind(va), relocations=rows,
                            bindings=refs, comparison=metrics))
        blob.extend(raw)
        control = "17" if name == "Bole" else "15"
        _, _, _, other, _ = arms.candidate(send / control, selector)
        assert len(other) == (863 if name == "Bole" else 387)
        controls[name] = dict(profile=control, length=len(other), sha256=digest(other))
    return bytes(blob), dict(target_sha256=SHA, records=records, controls=controls,
                             helpers=callees(node, image, folder, wanted))


def verify(node, blob, doc):
    assert node.frames[0x36b3f80]["end"] >= 0x36b66b5
    arms.verify(node, blob, doc)
    assert set(doc["helpers"]) == set(map(hex, arms.CALLS))
    for key, record in doc["helpers"].items():
        dest = int(key, 16)
        assert record["target_sha256"] == digest(node.body(dest))
        assert hex(node.frames[dest]["fde"]) == record["target_fde"]
        if dest == UINT:
            assert (record["length"], record["target_length"]) == (926, 901)
            status = "extent mismatch"
        elif dest == NEWTYPE:
            assert record["target_lsda"] == node.frames[dest]["lsda"]
            assert record["target_branch"] == node.body(dest)[53:77].hex()
            assert not record["comparison"]["relocation_qualified"]
            status = "unmatched, %d off-mask differences" % len(record["comparison"]["non_relocation_difference_offsets"])
        else:
            assert record["unwind"] == node.unwind(dest)
            assert record["comparison"]["relocation_qualified"]
            status = "relocation-qualified, CFI equal"
        print(key, arms.CALLS[dest], record["length"], record["target_length"], status)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Owned tagged rmp {r['name']}Action::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Four of six distinct direct helpers qualify across the pair. Gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=4)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, x, b, y = args.builds
        blob, doc = rebuild(node, a, x)
        assert (blob, doc) == rebuild(node, b, y)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
