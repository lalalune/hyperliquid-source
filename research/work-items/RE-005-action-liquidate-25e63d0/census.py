"""RE-005 #3912. Pretty JSON Liquidate, static ELF comparison only."""
import argparse
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Reuse the ELF readers and compiled wrapper check of the earlier pretty writer.
spec = importlib.util.spec_from_file_location(
    "pretty", HERE.parent / "RE-005-i3912-pretty-liquidate/census.py")
pretty = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pretty)
arms = pretty.arms
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare
candidate, compiled_caller = pretty.candidate, pretty.compiled_caller

WINDOW_PREFIX = "node115-aw-liquidate-asset-"
VA = 0x25e63d0
TARGETS = {VA: ("Liquidate", 0x2bcaf82)}
LENGTHS = {"Liquidate": 1243}


def layout(name):
    assert name == "Liquidate"
    panic = "internal error: entered unreachable code"
    words = {20: "LiquidateAction", 104: "user", 239: "defaultLiquidator", 374: "request",
             476: "Isolated", 558: "asset", 607: ": ", 640: "Cross", 722: "liquidator_to_assets",
             767: ": ", 793: "null", 915: "\n", 1035: "}", 1072: panic, 1208: panic}
    calls = {41: ("serialize_struct", 0x260fcc0), 628: ("arms..Asset", 0x2405f80),
             829: ("syntax", 0x5c54800), 845: ("arms..Map", 0x24a42d0),
             868: ("SerializeStructVariant$GT$3end", 0x262d130),
             1239: ("panic_const_sub_overflow", 0x1681e40)}
    for positions, label, address in [
        ((117, 252, 387, 576, 740), "serialize_key", 0x26077c0),
        ((218, 353), "encode", 0x2630fd0), ((500, 664), "serialize_struct_variant", 0x2506770),
        ((617, 777, 803, 928, 1048), "write_part", 0x2317660),
        ((1022, 1117, 1156, 1192), "do_reserve_and_handle", 0x231e050),
        ((1090, 1226), "panic", 0x1680e60),
    ]:
        for pos in positions:
            calls[pos] = (label, address)
    locations = {1079: 0x6433bb0, 1215: 0x6433ca0, 1233: 0x64338b8}
    slots = {829: 0x64e0b08, 1090: 0x64df730, 1226: 0x64df730, 1239: 0x64df848}
    return words, calls, locations, slots, {957: 985}


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    assert 0x2bc95f0 <= start < site + 5 <= node.frames[0x2bc95f0]["end"]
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
    words, calls, locations, slots, copies = layout(name)
    assert [r["offset"] for r in rows] == sorted([*words, *calls, *locations, *copies])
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
            original = {1079: (664, 42), 1215: (747, 42), 1233: (2032, 9)}
            profiled = {1079: (2327, 31), 1215: (776, 42), 1233: (2059, 9)}
            line, col = (original if target else profiled)[k]
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
        elif k in copies:
            assert r["kind"] == 9 and r["symbol"] == "memcpy"
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            call = copies[k]
            if call == k - 2:
                assert body[call:k] == bytes.fromhex("ff15")
            else:
                assert body[k-3:k] == bytes.fromhex("488b2d")
                assert body[call:call+2] == bytes.fromhex("ffd5")
            ref.update(external="memcpy", kind="GLOB_DAT", indirect_call_offset=call)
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
    # Keep the full default-loop miss and isolate the branch with alignment disabled.
    _, _, _, padded, _ = candidate(folder / "digits", "LiquidateAction")
    assert len(padded) == 1258
    im, a, _, raw, rows = candidate(folder / "unaligned", "LiquidateAction")
    diff = compare(raw, node.body(VA), rows)["non_relocation_difference_offsets"]
    assert diff == [633] and pc(raw, 0, 633) == 858
    row, = [r for r in rows if r["offset"] == 628]
    assert "arms..Asset" in row["symbol"]
    dst = pc(im.body(a), a, 628)
    info = dict(helper="Asset", target="0x2405f80", compiled_length=len(im.body(dst)))
    asset, = arms.helper_checks(folder, "unaligned", node, [info], [row]).values()
    assert asset["non_reloc_diffs"] == [9, 10, 11, 13]
    assert im.unwind(dst) == node.unwind(0x2405f80)
    return dict(default_length=len(padded), default_sha256=digest(padded),
                default_loop=padded[961:976].hex(), unaligned_sha256=digest(raw),
                differences=diff, jump=raw[632:637].hex(), asset=asset)


def rebuild(node, folder):
    blob, records = bytearray(), []
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", layout(name)[0][20])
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
                assert h["non_reloc_diffs"] == h["linked_diffs"] == []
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
        assert target[34:40].hex() == "41b803000000"
        for k in (204, 339):
            assert target[k:k+10].hex() == "be2a000000b914000000"
        assert target[131:135].hex() == "488d5320"
        assert target[266:275].hex() == "4c8b742408488d5334"
        assert target[429:439].hex() == "49bd0100000000000080"
        assert target[457:467].hex() == "488b2b498d45014839c5"
        assert target[467:469].hex() == "0f85" and pc(target, va, 469) == va+637
        # Both payloads fall through or jump to the same error test.
        assert target[591:595].hex() == "4883c308"
        assert target[632] == 0xe9 and pc(target, va, 633) == va+849
        assert target[849:854].hex() == "4885c00f85" and pc(target, va, 854) == va+1054
        assert target[781:786].hex() == "4c39ed7534"
        assert target[858:864].hex() == "41c644242001"
        child = node.body(0x2405f80)
        assert len(child) == 122 and child[12:14].hex() == "8b3f"
        assert child[19] == 0xe8 and pc(child, 0x2405f80, 20) == 0x243bf10
        assert child[73:75].hex() == "31c0"
        check = r["control"]
        assert check["default_length"] == 1258 and check["differences"] == [633]
        assert check["jump"] == "e9dd000000" and check["asset"]["non_reloc_diffs"] == [9, 10, 11, 13]
        assert check["asset"]["target_sha256"] == digest(child)
        print("Integer control", check)
        # The same dispatcher operand selects a different implementation in compact JSON.
        other = node.body(0x2bd0ef0)
        assert other[6546] == 0xe8 and pc(other, 0x2bd0ef0, 6547) == 0x25e68b0
        compact = node.body(0x25e68b0)
        assert len(compact) == 1755 and pc(compact, 0x25e68b0, 40) == 0x26101a0
        for k, word in [(19, b"LiquidateAction"), (431, b"Isolated"), (543, b"asset"),
                        (729, b"Cross"), (849, b"liquidator_to_assets")]:
            assert node.read(pc(compact, 0x25e68b0, k), len(word)) == word
        print("Compact sibling excluded", hex(0x25e68b0), len(compact), digest(compact))


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged pretty JSON {layout(r['name'])[0][20]}::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, outlined Asset and map calls with a shared result check. Helper gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def replay_key(doc):
    """Keep helper identity and sharing while abstracting Rust symbol disambiguators."""
    out = json.loads(json.dumps(doc, sort_keys=True))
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
            census.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        saved = json.loads(census.read_text())
        assert blob == bodies.read_bytes() and replay_key(doc) == replay_key(saved)
        if doc != saved:
            print("Rust symbol hash suffixes differ from saved run")

    verify(node, bodies.read_bytes(), json.loads(census.read_text()))
