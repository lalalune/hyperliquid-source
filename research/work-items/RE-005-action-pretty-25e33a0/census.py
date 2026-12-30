"""RE-005 #3912. Pretty JSON leverage, isolated margin and cancellation, static ELF comparison only."""
import argparse
import importlib.util
import json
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

WINDOW_PREFIX = "node115-aw-pretty-margin-"
UPDATE, MARGIN, CANCEL = "UpdateUserLeverage", "UpdateIsolatedMargin", "Cancel"
TARGETS = {0x25e33a0: (UPDATE, 0x2bcb2ca), 0x25e4820: (MARGIN, 0x2bc9bd2), 0x25e5ac0: (CANCEL, 0x2bca8ee)}
LENGTHS = {UPDATE: 1186, MARGIN: 1186, CANCEL: 780}
WIRE = {UPDATE: "updateLeverage", MARGIN: "updateIsolatedMargin", CANCEL: "cancel"}


def layout(name):
    header = ("serialize_struct", 0x260fcc0)
    key = ("serialize_key", 0x26077c0)
    if name == CANCEL:
        words = {38: "CancelAction", 116: "cancels", 221: "f"}
        calls = {53: header, 129: key, 196: ("records", 0x255ccc0), 234: key}
        copies = {428: 456}
        reserves = (493, 616, 652, 688, 721, 754)
        syntax, panic, sub = 523, 592, 776
    else:
        d = int(name == MARGIN)
        words = {20: name+"Action", 104: "asset", 260: "isBuy" if d else "isCross",
                 433+d: "ntli" if d else "leverage"}
        calls = {41: header, 117: key, 191: ("6digits", 0x243bf10), 273: key,
                 446+d: key, 519+2*d: ("6digits", 0x25fb780 if d else 0x25fb8f0)}
        copies = {237: 235, 565+2*d: 563+2*d, 671+2*d: 712}
        reserves = (749, 876, 913, 949, 982, 1019, 1058, 1094, 1127, 1160)
        syntax, panic, sub = 825, 852, 1182
    for k in reserves:
        calls[k] = ("do_reserve_and_handle", 0x231e050)
    calls[syntax] = ("syntax", 0x5c54800)
    words[panic-18] = "internal error: entered unreachable code"
    calls[panic] = ("panic", 0x1680e60)
    calls[sub] = ("panic_const_sub_overflow", 0x1681e40)
    slots = {syntax: 0x64e0b08, panic: 0x64df730, sub: 0x64df848}
    return words, calls, {panic-11: 0x6433bb0, sub-6: 0x64338b8}, slots, copies


def caller(im, va, name, target):
    if target:
        site = TARGETS[va][1]
        start = site - 95
        assert 0x2bc95f0 <= start < site + 5 <= im.frames[0x2bc95f0]["end"]
        block = im.read(start, 100)
        assert block[:4] == bytes.fromhex("4883c708")
    else:
        marker = "4arms" + {UPDATE: "6update", MARGIN: "6margin", CANCEL: "5write"}[name] + "17h"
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
            if locations[k] == 0x6433bb0:
                line, col = (664, 42) if target else (2326, 5)
            else:
                line, col = (2032, 9) if target else (2342, 5)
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


def controls(folder, name, node, va):
    _, _, _, raw, rows = candidate(folder / "inline", name + "Action")
    assert len(raw) == (780 if name == CANCEL else 1182)
    result = dict(length=len(raw), sha256=digest(raw))
    if name == CANCEL:
        result["comparison"] = compare(raw, node.body(va), rows)
        assert not result["comparison"]["relocation_qualified"]
    return result


def helper_pairs(node, im, folder, refs, linked, rows):
    pairs = {}
    for ref, src, row in zip(refs, linked, rows, strict=True):
        if "helper" not in ref:
            continue
        dst = int(ref.get("got_target", ref["target"]), 16)
        addr = int(src.get("got_target", src["target"]), 16)
        if (dst, addr) in pairs:
            continue
        info = dict(ref, target=hex(dst), compiled_length=src["length"])
        if row["symbol"].startswith(".text.unlikely."):
            row = dict(row, symbol=row["symbol"].removeprefix(".text.unlikely."))
        if dst in (0x1680e60, 0x1681e40):
            h = dict(target=hex(dst), target_sha256=ref["sha256"], target_length=ref["length"],
                     compiled_length=src["length"])
        else:
            h, = arms.helper_checks(folder, "ordinary", node, [info], [row]).values()
        h["linked_start"] = hex(addr)
        if "relocations" in h:
            h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            assert h["linked_diffs"] == h["non_reloc_diffs"]
        if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
            h.update(unwind=node.unwind(dst), compiled_unwind=im.unwind(addr))
        if dst in (0x243bf10, 0x25fb8f0) and src["length"] == 5:
            assert im.body(addr)[0] == 0xe9
            tail = pc(im.body(addr), addr, 1)
            h.update(tail=hex(tail), tail_length=len(im.body(tail)), tail_sha256=digest(im.body(tail)))
            sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                    if s["st_value"] == tail and "itoa" in s.name and "u32" in s.name and "5write" in s.name]
            assert h["tail_length"] == sym["st_size"] == 321
            inner, = arms.helper_checks(folder, "ordinary", node,
                [dict(info, compiled_length=321)], [dict(symbol=sym.name)]).values()
            inner["linked_diffs"] = compare(im.body(tail), node.body(dst), inner["relocations"])["non_relocation_difference_offsets"]
            assert inner["linked_diffs"] == inner["non_reloc_diffs"]
            h.update(tail_symbol=sym.name, tail_comparison=inner, tail_unwind=im.unwind(tail))
        pairs[dst, addr] = h
    return list(pairs.values())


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
        helpers = helper_pairs(node, im, folder, refs, linked, rows)
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va, name, True), compiled_caller=caller(im, start, name, False), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=controls(folder, name, node, va)))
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
        assert {int(h["target"], 16) for h in r["helpers"]} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"]:
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            assert h["target_length"] == len(node.body(dst))
            if "relocations" in h:
                assert h["non_reloc_diffs"] == h["linked_diffs"]
            if "tail_comparison" in h:
                t = h["tail_comparison"]
                assert t["target_sha256"] == h["target_sha256"]
                print("u32 tail", hex(dst), "fixed differences", t["linked_diffs"],
                      "CFI equal", h["tail_unwind"] == node.unwind(dst))
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"]
            print(hex(dst), "build and node sizes", h["compiled_length"], h["target_length"],
                  "unmasked differences", h.get("non_reloc_diffs", "not compared"),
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
        if r["name"] == CANCEL:
            assert target[529:533].hex() == "4d897e10"
            assert target[200:205].hex() == "4885c00f85"
            assert not r["control"]["comparison"]["relocation_qualified"]
            cloid = node.body(0x25e2570)
            assert pc(cloid, 0x25e2570, 196) == 0x2524b60
            assert not compare(raw, cloid, rows)["relocation_qualified"]
        else:
            margin = int(r["name"] == MARGIN)
            assert target[182:185] == bytes([0x8b, 0x7b, 4 + 4*margin])
            assert target[253:257] == bytes([0x0f, 0xb6, 0x6b, 8 + 4*margin])
            assert target[336:340].hex() == "40f6c501"
            assert target[428:430+margin].hex() == ("4c8b33" if margin else "8b2b")
            assert target[759:763].hex() == "4c897310"
            assert r["control"]["length"] == 1182
        print("Inline append control", r["control"]["length"], r["control"]["sha256"])
    a, b, _ = doc["records"]
    assert not compare(blob[:1186], node.body(b["start"]), a["relocations"])["relocation_qualified"]
    print("Cross-pair and client-order-id substitutions rejected.")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        if r["name"] == CANCEL:  # already covered by node115-fp-i3912-alt-layout-25e5ac0
            continue
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged pretty JSON {r['name']}Action::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, checked dispatcher tags and key literals, separate indentation append. Helper gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def replay_view(doc):
    """Compare records across checkout paths, after fully checking both local links."""
    import copy
    import re
    def stable(symbol):
        symbol = re.sub(r"17h[0-9a-f]{16}E", "17h...E", symbol)
        symbol = re.sub(r"\.llvm\.\d+$", ".llvm.*", symbol)
        return re.sub(r"\.Lanon\.[0-9a-f]{32}\.", ".Lanon.*.", symbol)
    out = copy.deepcopy(doc)
    for r in out["records"]:
        for key in ("name", "symbol"):
            if key in r:
                r[key] = stable(r[key])
        for row in r["relocations"]:
            row["symbol"] = stable(row["symbol"])
        # Rust metadata varies with Cargo's absolute remap flag. Link order
        # changes the addresses and displacements of locally linked helpers.
        caller_info = r["compiled_caller"]
        for key in ("dispatch", "site", "parent", "via", "sequence"):
            caller_info.pop(key, None)
        caller_info["literals"] = sorted(caller_info["literals"])
        block = bytes.fromhex(caller_info["block_hex"])
        # Only local caller telemetry. Both links have already resolved
        # the four RIP-relative tag loads and the call into the parent.
        caller_info["block_hex"] = b"".join(block[a:b] for a, b in
            ((0, 7), (11, 27), (31, 48), (52, 69), (73, 96))).hex()
        for ref in r["compiled_bindings"]:
            ref.pop("target", None)
            if "helper" in ref:
                for key in ("fde", "sha256", "got_target"):
                    ref.pop(key, None)
        for helper in r["helpers"]:
            helper.pop("linked_start", None)
            if "tail_symbol" in helper:
                helper.pop("tail")
                helper.pop("tail_sha256")
                helper["tail_symbol"] = stable(helper["tail_symbol"])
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
        assert blob == bodies.read_bytes() and replay_view(doc) == replay_view(saved)
        verify(node, blob, doc)


    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
