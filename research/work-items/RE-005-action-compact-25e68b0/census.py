"""RE-005 #3912. Compact JSON Liquidate, static ELF comparison only."""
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
candidate, compiled_caller = pretty.candidate, pretty.compiled_caller

WINDOW_PREFIX = "node115-aw-compact-liquidate-"
VA = 0x25e68b0
TARGETS = {VA: ("Liquidate", 0x2bd2882)}
LENGTHS = {"Liquidate": 1755}


def layout(name):
    assert name == "Liquidate"
    words = {19: "LiquidateAction", 108: "user", 154: "defaultLiquidator", 270: "request",
             431: "Isolated", 543: "asset", 603: "}", 623: "}", 729: "Cross",
             849: "liquidator_to_assets", 926: "null", 1733: "internal error: entered unreachable code"}
    calls = {40: ("serialize_struct", 0x26101a0), 561: ("5entry", 0x25a0dc0),
             662: ("syntax", 0x5c54800), 952: ("arms..Map", 0x24a41f0),
             1751: ("panic", 0x1680e60)}
    for positions, label, address in [
        ((123, 169), "5entry", 0x259da10),
        ((283, 444, 742, 862), "format_escaped_str_contents", 0x25bf330),
        ((613, 633, 939), "write_part", 0x2317660),
        (range(1090, 1718, 33), "do_reserve_and_handle", 0x231e050),
    ]:
        for pos in positions:
            calls[pos] = (label, address)
    return words, calls, {1740: 0x6433cb8}, {662: 0x64e0b08, 1751: 0x64df730}


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    assert 0x2bd0ef0 <= start < site + 5 <= node.frames[0x2bd0ef0]["end"]
    block = node.read(start, 100)
    assert block[:4] == bytes.fromhex("4883c708") and block[95] == 0xe8 and pc(block, start, 96) == va
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", "liquidate")):
        assert block[k-3:k] == bytes.fromhex("488d05")
        dst = pc(block, start, k)
        assert node.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def bindings(image, start, rows, name, target):
    body = image.body(start)
    words, calls, locations, slots = layout(name)
    assert [r["offset"] for r in rows] == sorted([*words, *calls, *locations])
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
        elif k in locations:
            assert r["kind"] == 2 and (not target or dst == locations[k])
            length = int.from_bytes(image.read(dst+8, 8), "little")
            path = image.read(image.relative[dst], length)
            line, col = (768 if target else 790), 42
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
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


def controls(node, folder):
    # The normal slice append outlines two calls rather than inlining their capacity paths.
    im, va, _, raw, rows = candidate(folder / "standard", "LiquidateAction")
    assert len(raw) == 1653
    callee, = {pc(im.body(va), va, k) for k in (970, 983)}
    calls = [r for r in rows if r["offset"] in (970, 983)]
    assert len(calls) == 2 and all("append_elements" in r["symbol"] for r in calls)
    assert all(raw[r["offset"] - 1] == 0xe8 for r in calls)
    return dict(length=len(raw), sha256=digest(raw), close_bytes=raw[961:987].hex(),
                calls=calls, callee=hex(callee), callee_sha256=digest(im.body(callee)))


def rebuild(node, folder):
    blob, records = bytearray(), []
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", layout(name)[0][19])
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
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), compiled_caller=compiled_caller(im, start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=controls(node, folder)))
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
        assert caller(node, va) == r["caller"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            assert h["target_length"] == len(node.body(dst))
            if "relocations" in h:
                expected = list(range(34, 39)) + list(range(67, 74)) if dst == 0x259da10 else []
                assert h["non_reloc_diffs"] == h["linked_diffs"] == expected
            else:
                assert h["compiled_length"] != h["target_length"]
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
        assert target[33:39].hex() == "41b803000000"
        assert target[101:105].hex() == "498d4e20" and target[147:151].hex() == "498d4e34"
        assert target[331:341].hex() == "49bc0100000000000080"
        assert target[356:367].hex() == "4d8b2e498d4424014939c5"
        assert target[367:369].hex() == "0f85" and pc(target, va, 369) == va+671
        assert target[485:489].hex() == "4983c608"
        assert target[918:923].hex() == "4d39e57516"
        assert target[956:961].hex() == "4885c0755f"
        for off in (981, 1012, 1043):
            assert target[off:off+4].hex() == "c604307d"
        asset = node.body(0x25a0dc0)
        assert asset[172:174].hex() == "8b3b"
        assert asset[177] == 0xe8 and pc(asset, 0x25a0dc0, 178) == 0x243bf10
        assert r["control"]["length"] == 1653
        assert r["control"]["close_bytes"] == "488b3bbe7d000000e800000000" * 2
        print("Slice append control", r["control"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged compact JSON {layout(r['name'])[0][19]}::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, outlined address and asset entries, nested compact Cross map and Isolated variant. Helper gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def replay_key(doc):
    """Keep helper identity and sharing while abstracting Rust symbol disambiguators."""
    out = json.loads(json.dumps(doc))
    seen = {}
    for record in out["records"]:
        for row in record["relocations"]:
            sym = row["symbol"]
            if sym.startswith(".text._ZN") and re.search(r"17h[0-9a-f]{16}E$", sym):
                # Distinct instances of one generic must remain distinct in the same order.
                row["symbol"] = (sym[:-20], seen.setdefault(sym, len(seen)))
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
            print("Rust symbol hash suffixes differ from saved run")

    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
