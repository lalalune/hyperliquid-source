"""RE-005 #3912. Owned GovPropose and all six directly called functions."""
import argparse
import importlib.util
from io import BytesIO
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare
VA = 0x44b4a70
WINDOW_PREFIX = "node115-aw-owned-gov-"
arms.SPECS = {VA: ("GovPropose", "govPropose", 0x36b4e79, 1074, "18",
                   "signatureChainId hyperliquidChain description category nonce")}
arms.CALLS = {0x41c6610: "write_str", 0x3ee76a0: "serialize_uint", 0x467f2d0: "Chain",
              0x3c31230: "GovCategory", 0x44f77c0: "serialize_field",
              0x43bd910: "do_reserve_and_handle"}


def indirect(image, slot):
    for r in image.elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_offset"] == slot:
            assert r["r_info_type"] == 6
            return image.elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
    raise AssertionError(hex(slot))


def edges(node, image, dest, src, rels):
    results = []
    for r in rels:
        k = r["offset"]
        x = pc(node.body(dest), dest, k)
        y = pc(image.body(src), src, k)
        item = dict(offset=k, node=hex(x), linked=hex(y))
        results.append(item)
        if r["kind"] == 9:
            if x == 0x64df508:
                assert indirect(node, x) == indirect(image, y) == "memcpy"
                item["external"] = "memcpy"
                continue
            x, y = node.relative[x], image.relative[y]
            item.update(node_pointee=hex(x), linked_pointee=hex(y))
        if x in node.frames:
            item.update(target_length=len(node.body(x)), compiled_length=len(image.body(y)))
        elif x in (0x7db279, 0x7d1d71):
            lit = {0x7db279: b"Unvalidated", 0x7d1d71: b"destinationChainId"}[x]
            assert node.read(x, len(lit)) == image.read(y, len(lit)) == lit
            item.update(literal=lit.decode())
        elif x in (0x7d3f8c, 0x7b389c):
            # Four signed displacements from the table base, same case order.
            def cases(im, table, base):
                return [table + int.from_bytes(im.read(table+i, 4), "little", signed=True) - base
                        for i in range(0, 16, 4)]
            offsets = cases(node, x, dest)
            assert offsets == cases(image, y, src)
            assert len(set(offsets)) == 4 and all(0 <= o < len(node.body(dest)) for o in offsets)
            item.update(case_offsets=offsets, target_table=node.read(x, 16).hex(),
                        linked_table=image.read(y, 16).hex())
        else:
            assert x == 0x647af08 and dest == 0x3ee76a0
            item.update(target_data=node.read(x, 24).hex(), linked_data=image.read(y, 24).hex(),
                        target_path_len=int.from_bytes(node.read(x+8, 8), "little"),
                        linked_path_len=int.from_bytes(image.read(y+8, 8), "little"))
    return results


def helper_checks(folder, mode, node, refs, rows, name="GovPropose", capture=None):
    # A private ThinLTO import can have the original symbol and a different
    # body. Require the object to agree with the actual linked call target.
    image = Image(folder / mode / "tagged_arm_rmp")
    parent, = [s["st_value"] for s in image.elf.get_section_by_name(".symtab").iter_symbols()
               if name + "Action$GT$9serialize" in s.name and s["st_size"]]
    wanted = {}
    for ref, row in zip(refs, rows):
        if "helper" not in ref:
            continue
        name = row["symbol"].removeprefix(".text.")
        src = pc(image.body(parent), parent, row["offset"])
        dest = int(ref["target"], 16)
        assert wanted.setdefault(name, (src, dest)) == (src, dest)
    assert {dst for _, dst in wanted.values()} == set(arms.CALLS)
    checks = {}
    sizes = {name: [] for name in wanted}
    for obj in sorted((folder / mode).glob("*.o")):
        data = obj.read_bytes()
        if not any(s.encode() in data for s in wanted):
            continue
        elf = ELFFile(BytesIO(data))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name not in wanted or not sym["st_size"]:
                continue
            src, dest = wanted[sym.name]
            linked, target = image.body(src), node.body(dest)
            start, size = sym["st_value"], sym["st_size"]
            sizes[sym.name].append(size)
            if size != len(linked):
                continue
            sec = elf.get_section(sym["st_shndx"])
            raw = sec.data()[start:start+size]
            tab = elf.get_section_by_name(".rela" + sec.name)
            rels = [dict(offset=r["r_offset"]-start, width=4, kind=r["r_info_type"],
                         addend=r["r_addend"]) for r in tab.iter_relocations()
                    if start <= r["r_offset"] < start + size] if tab else []
            assert all(r["kind"] in (2, 4, 9) and r["addend"] == -4 for r in rels)
            if not compare(raw, linked, rels)["relocation_qualified"]:
                continue
            metrics = compare(raw, target, rels)
            assert metrics["relocation_qualified"] and compare(linked, target, rels)["relocation_qualified"]
            assert node.unwind(dest) == image.unwind(src)
            key = hex(dest)
            item = dict(symbol=sym.name, object_sha256=digest(raw), target_sha256=digest(target),
                        length=size, relocations=rels, comparison=metrics, unwind=node.unwind(dest),
                        edges=edges(node, image, dest, src, rels))
            if dest == capture:
                item.update(object_hex=raw.hex(), target_fde=hex(node.frames[dest]["fde"]))
            assert checks.setdefault(key, item) == item
    assert set(checks) == set(map(hex, arms.CALLS))
    for item in checks.values():
        item["object_lengths"] = sorted(sizes[item["symbol"]])
    return checks


def controls(folder, node, raw):
    im, start, _, other, rels = arms.candidate(folder / "16", "GovPropose")
    assert raw == other
    refs = arms.bindings(node, VA, rels, im, start)
    lengths = {r["compiled_length"] for r in refs if r.get("helper") == "write_str"}
    assert lengths == {650} and len(node.body(0x41c6610)) == 532
    _, _, _, short, _ = arms.candidate(folder / "17", "GovPropose")
    assert len(short) == 1058
    _, _, _, send, send_rels = arms.candidate(folder / "16", "SendToEvmWithData")
    dest = 0x44cac50
    diff = compare(send, node.body(dest), send_rels)["non_relocation_difference_offsets"]
    assert diff == [714, 715]
    return dict(sixteen=dict(body_sha256=digest(other), write_str=650),
                seventeen=dict(length=len(short), body_sha256=digest(short)),
                send=dict(va=hex(dest), length=len(send), object_sha256=digest(send),
                          differences=diff, target=node.body(dest)[714:721].hex(),
                          source=send[714:721].hex()))


def verify(node, blob, doc):
    assert node.frames[0x36b3f80]["end"] >= 0x36b4ee3
    arms.verify(node, blob, doc)
    rec, = doc["records"]
    assert set(rec["helpers"]) == set(map(hex, arms.CALLS))
    for key, h in rec["helpers"].items():
        dest = int(key, 16)
        assert h["target_sha256"] == digest(node.body(dest))
        assert h["unwind"] == node.unwind(dest)
        assert h["comparison"]["relocation_qualified"]
        print(key, arms.CALLS[dest], h["length"], "B, CFI OK, object sizes", h["object_lengths"])


# Reuse the tagged-arm comparator with this packet's helper and CGU controls.
def rebuild(node, folder):
    records, blob = [], bytearray()
    for va, (name, tag, _, size, profile, _) in arms.SPECS.items():
        image, start, sym, raw, rows = arms.candidate(folder / profile, name)
        target = node.body(va)
        assert len(target) == len(raw) == size, (name, len(raw))
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(image.body(start), target, rows)["relocation_qualified"]
        assert node.unwind(va) == image.unwind(start)
        refs = arms.bindings(node, va, rows, image, start)
        records.append(dict(start=va, end=va+size, name=name, tag=tag, profile=profile,
                            symbol=sym, source_offset=len(blob), source_body_sha256=digest(raw),
                            target_body_sha256=digest(target), target_fde=hex(node.frames[va]["fde"]),
                            caller=arms.caller(node, va), unwind=node.unwind(va), relocations=rows,
                            bindings=refs, comparison=metrics,
                            helpers=helper_checks(folder, profile, node, refs, rows)))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records, controls=controls(folder, node, blob))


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
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. All six direct helpers checked separately.",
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
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
