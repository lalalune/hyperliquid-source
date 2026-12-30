"""RE-005 #3912. Compact JSON leverage and isolated margin, static ELF comparison only."""
import argparse
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Reuse the ELF readers and compiled wrapper check of the earlier pretty writer.
spec = importlib.util.spec_from_file_location(
    "pretty", ROOT / "research/work-items/RE-005-i3912-pretty-liquidate/census.py")
pretty = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pretty)
arms = pretty.arms
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare
candidate = pretty.candidate

WINDOW_PREFIX = "node115-aw-compact-margin-"
UPDATE, MARGIN = "UpdateUserLeverage", "UpdateIsolatedMargin"
TARGETS = {0x25e3850: (UPDATE, 0x2bd2bca), 0x25e4fe0: (MARGIN, 0x2bd14d2)}
LENGTHS = {UPDATE: 679, MARGIN: 681}
WIRE = {UPDATE: "updateLeverage", MARGIN: "updateIsolatedMargin"}


def layout(name):
    d = int(name == MARGIN)
    words = {17: name + "Action", 105: "asset", 148: "isBuy" if d else "isCross",
             256+d: "ntli" if d else "leverage"}
    calls = {38: ("serialize_struct", 0x26101a0), 118: ("5entry", 0x25a0dc0),
             161: ("5entry", 0x259ef80), 269+d: ("format_escaped_str_contents", 0x25bf330),
             345+2*d: ("6digits", 0x25fb780 if d else 0x25fb8f0),
             458+2*d: ("syntax", 0x5c54800)}
    for pos in (494, 527, 560, 597, 633, 666):
        calls[pos+2*d] = ("do_reserve_and_handle", 0x231e050)
    return words, calls, {458+2*d: 0x64e0b08}, 391+2*d


def caller(im, va, name, target):
    if target:
        site = TARGETS[va][1]
        start = site - 95
        assert 0x2bd0ef0 <= start < site + 5 <= im.frames[0x2bd0ef0]["end"]
        block = im.read(start, 100)
        assert block[:4] == bytes.fromhex("4883c708")
    else:
        marker = "4arms6" + ("update" if name == UPDATE else "margin") + "17h"
        sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                if marker in s.name and s["st_size"]]
        start = sym["st_value"]
        site = start+95
        block = im.body(start)
        assert len(block) == 105 and block[87:95].hex() == "48897424404889e6"
    assert block[95] == 0xe8 and pc(block, start, 96) == va
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", WIRE[name])):
        assert block[k-3:k] == bytes.fromhex("488d05")
        dst = pc(block, start, k)
        assert im.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def bindings(image, start, rows, name, target):
    body = image.body(start)
    words, calls, slots, copy = layout(name)
    assert [r["offset"] for r in rows] == sorted([*words, *calls, copy])
    refs = []
    for r in rows:
        k = r["offset"]
        assert r["width"] == 4 and r["addend"] == -4
        dst = pc(body, start, k)
        ref = dict(offset=k, target=hex(dst))
        if k in words:
            word = words[k]
            assert r["kind"] == 2 and image.read(dst, len(word)) == word.encode()
            ref.update(literal=word)
        elif k == copy:
            assert r["kind"] == 9 and r["symbol"] == "memcpy"
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            assert body[k-2:k] == bytes.fromhex("ff15")
            ref.update(external="memcpy", kind="GLOB_DAT", indirect_call_offset=k-2)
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


def controls(folder, name):
    im, va, _, raw, rows = candidate(folder / "inline", name + "Action")
    assert len(raw) == (995 if name == UPDATE else 1046)
    assert all("6digits" not in r["symbol"] for r in rows)
    return dict(length=len(raw), sha256=digest(raw), linked_sha256=digest(im.body(va)))


def rebuild(node, folder):
    blob, records = bytearray(), []
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", name + "Action")
        target = node.body(va)
        assert len(raw) == len(target) == LENGTHS[name]
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
        refs = bindings(node, va, rows, name, True)
        linked = bindings(im, start, rows, name, False)
        # Compare GOT destinations as functions, keeping slot VAs in the bindings.
        helpers = {}
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if "helper" not in ref:
                continue
            dst = int(ref.get("got_target", ref["target"]), 16)
            addr = int(src.get("got_target", src["target"]), 16)
            if hex(dst) in helpers:
                assert helpers[hex(dst)]["linked_start"] == hex(addr)
                continue
            info = dict(ref, target=hex(dst), compiled_length=src["length"])
            if row["symbol"].startswith(".text.unlikely."):
                row = dict(row, symbol=row["symbol"].removeprefix(".text.unlikely."))
            h, = arms.helper_checks(folder, "ordinary", node, [info], [row]).values()
            helpers[hex(dst)] = h
            h["linked_start"] = hex(addr)
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
        if name == UPDATE:
            converted = im.body(int(helpers["0x25fb8f0"]["linked_start"], 16))
            assert converted[273:279].hex() == "4883f80b7310"
            helpers["0x25fb8f0"]["limit_bytes"] = converted[273:279].hex()
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va, name, True), compiled_caller=caller(im, start, name, False), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=controls(folder, name)))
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
        assert set(r["compiled_caller"]["literals"]) == set(r["caller"]["literals"])
        assert caller(node, va, r["name"], True) == r["caller"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            assert h["target_length"] == len(node.body(dst))
            if "relocations" in h:
                expected = [276, 277] if dst == 0x25fb8f0 else []
                assert h["non_reloc_diffs"] == h["linked_diffs"] == expected
            else:
                assert h["compiled_length"] != h["target_length"]
            if dst == 0x25fb8f0:
                assert node.body(dst)[273:279].hex() == "4883f80a7710"
                assert h["limit_bytes"] == "4883f80b7310"
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"]
            print(hex(dst), "build and node sizes", h["compiled_length"], h["target_length"],
                  "unmasked differences", h.get("non_reloc_diffs", "unequal lengths"),
                  "CFI", "open" if "unwind" not in h else
                  ("equal" if h["unwind"] == h["compiled_unwind"] else "different"))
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
        d = int(r["name"] == MARGIN)
        assert target[31:37].hex() == "41b803000000"
        assert target[98:102] == bytes.fromhex("488d4b") + bytes([4+4*d])
        assert target[141:145] == bytes.fromhex("488d4b") + bytes([8+4*d])
        assert target[122:127].hex() == "4885c00f85"
        assert target[165:171].hex() == "803c24000f85"
        assert target[175:177+d] == bytes.fromhex("488b1b" if d else "8b1b")
        assert r["control"]["length"] == (1046 if d else 995)
    # Near twins are not interchangeable even over the common prefix.
    a, b = doc["records"]
    left, right = node.body(a["start"]), node.body(b["start"])
    assert not compare(blob[:len(left)], right[:len(left)], a["relocations"])["relocation_qualified"]
    print("Cross-pair substitution rejected. Inline controls", a["control"], b["control"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged compact JSON {layout(r['name'])[0][17]}::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, outlined asset and bool entries, final integer conversion. Helper gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def replay_key(doc):
    """Keep helper identity and sharing while abstracting Rust symbol disambiguators."""
    out = json.loads(json.dumps(doc))
    seen = {}
    # Rust disambiguators can reverse the two adjacent conversion functions.
    # Retain their common block base, extents, object hashes, relocations,
    # unwind and exact sets of linked non-relocation differences.
    digits = []
    for record in out["records"]:
        dst = "0x25fb8f0" if record["name"] == UPDATE else "0x25fb780"
        helper = record["helpers"][dst]
        ref, = [x for x in record["compiled_bindings"] if x.get("helper") == "6digits"]
        assert ref["target"] == helper.pop("linked_start")
        assert ref["length"] == helper["compiled_length"] == helper["target_length"]
        assert helper["non_reloc_diffs"] == helper["linked_diffs"]
        digits.append((int(ref.pop("target"), 16), int(ref.pop("fde"), 16), ref["length"]))
        ref.pop("sha256")  # linked displacement bytes change with order
        for row in record["relocations"]:
            sym = row["symbol"]
            if sym.startswith(".text._ZN") and re.search(r"17h[0-9a-f]{16}E$", sym):
                # Distinct instances of one generic must remain distinct in the same order.
                row["symbol"] = (sym[:-20], seen.setdefault(sym, len(seen)))
    first, second = sorted(digits)
    assert second[0] == first[0] + ((first[2]+15) & ~15)
    assert second[1] == first[1] + {321: 32, 366: 48}[first[2]]
    out["conversion_block"] = first[:2]
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('assertions required')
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
        saved = json.loads(census.read_text(encoding="utf-8"))
        assert blob == bodies.read_bytes() and replay_key(doc) == replay_key(saved)
        if doc != saved:
            print("Rust disambiguator or conversion order differs from saved run")

    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
