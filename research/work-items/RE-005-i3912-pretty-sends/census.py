"""RE-005 #3912. Pretty JSON tagged sends payloads, static ELF comparison only."""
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

WINDOW_PREFIX = "node115-aw-pretty-sends-"
TARGETS = {0x44d1b30: ("SpotSend", 0x36b0f29), 0x44b19c0: ("SendAsset", 0x36af831),
           0x44cb110: ("SendToEvmWithData", 0x36af6f6)}
LENGTHS = {"SpotSend": 393, "SendAsset": 540, "SendToEvmWithData": 595}
# Only keys passed directly by the arm. Two EVM names are in field helpers.
FIELDS = {
    "SendToEvmWithData": "signatureChainId hyperliquidChain token amount sourceDex destinationRecipient destinationChainId gasLimit nonce",
    "SpotSend": "signatureChainId hyperliquidChain destination token amount time",
    "SendAsset": "signatureChainId hyperliquidChain destination sourceDex destinationDex token amount fromSubAccount nonce",
}
OFFSETS = {
    "SendToEvmWithData": [11, 32, 104, 119, 149, 164, 187, 205, 236, 251, 282, 297, 328, 343,
                          0x171, 0x193, 0x1a2, 0x1c0, 0x1cf, 0x1e6, 0x204, 0x216, 0x229, 0x249],
    "SpotSend": [11, 32, 101, 116, 143, 158, 181, 199, 230, 245, 272, 287, 314, 332, 351, 383],
    "SendAsset": [11, 32, 104, 119, 149, 164, 187, 205, 236, 251, 282, 297, 328, 343, 374, 389,
                  416, 431, 461, 479, 498, 530],
}


def destinations(name):
    if name == "SendToEvmWithData":
        return [0x471ba50, 0x466ce30, 0x4643540] + [0x4647370] * 4 + [
            0x44f4cb0, 0x466e100, 0x4648c20, 0x44f3ee0, 0x4649af0, 0x44f4f10, 0x5c54800]
    return [0x471ba50, 0x466ce30, 0x4643540] + [0x4647370] * (len(FIELDS[name].split()) - 3) + [
        0x4649af0, 0x44f4f10, 0x5c54800]


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    assert 0x36aef70 <= start < site + 5 <= node.frames[0x36aef70]["end"]
    block = node.read(start, 100)
    assert block[:4] == bytes.fromhex("4883c708") and block[95] == 0xe8 and pc(block, start, 96) == va
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", name[0].lower() + name[1:])):
        assert block[k-3:k] == bytes.fromhex("488d05")
        dst = pc(block, start, k)
        assert node.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def bindings(image, start, rows, name, target):
    body = image.body(start)
    offsets = OFFSETS[name]
    assert [r["offset"] for r in rows] == offsets
    fields = {0x171: "addressEncoding", 0x1e6: "data"} if name == "SendToEvmWithData" else {}
    direct = [k for k in offsets if k not in fields]
    words = dict(zip(direct[:-2:2], [name + "Action"] + FIELDS[name].split(), strict=True))
    calls = iter(destinations(name))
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
        else:
            expected = next(calls)
            if k == offsets[-1]:
                assert r["kind"] == 9 and body[k-2:k] == b"\xff\x15"
                assert not target or dst == 0x64e0b08
                dst = image.relative[dst]
                ref.update(got_target=hex(dst))
                helper = "syntax"
            else:
                assert r["kind"] in (2, 4) and body[k-1] == 0xe8
                helper = "serialize_struct" if k == 32 else "end" if k == offsets[-2] else "serialize_entry"
                if k in fields:
                    helper = "serialize_field"
                    if target:
                        code = image.body(dst)
                        assert code[20:23] == bytes.fromhex("488d35")
                        key = pc(code, dst, 23)
                        assert image.read(key, len(fields[k])) == fields[k].encode()
                        assert code[27] == 0xba and int.from_bytes(code[28:32], "little") == len(fields[k])
                        assert code[32] == 0xe8 and pc(code, dst, 33) == 0x4713ba0
                        ref.update(field=fields[k], literal_va=hex(key))
            assert helper in r["symbol"] and (not target or dst == expected)
            ref.update(helper=helper, length=len(image.body(dst)), sha256=digest(image.body(dst)),
                       fde=hex(image.frames[dst]["fde"]), lsda=image.frames[dst]["lsda"])
        refs.append(ref)
    assert next(calls, None) is None
    entries = [r["target"] for r in refs if r.get("helper") == "serialize_entry"]
    if fields:
        assert len(set(entries[2:6])) == 1
        # Distinct Units and Nonce object symbols alias after linking only in the rebuild.
        assert (entries[-2] == entries[-1]) == (not target)
        assert len(set(entries)) == (6 if target else 5)
        assert rows[18]["symbol"] != rows[21]["symbol"]
    else:
        assert len(set(entries[2:-1])) == 1 and len(set(entries)) == 4
    return refs


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "175/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = arms.candidate(folder / "125", name)
        target = node.body(va)
        assert len(raw) == len(target) == LENGTHS[name]
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
        refs = bindings(node, va, rows, name, True)
        linked = bindings(im, start, rows, name, False)
        for ref, src in zip(refs, linked):
            if "helper" in ref:
                ref["compiled_length"] = src["length"]
        # Compare GOT destinations as functions, keeping slot VAs in the bindings.
        helpers = arms.helper_checks(folder, "125", node, [
            dict(r, target=r.get("got_target", r["target"])) for r in refs], rows)
        for ref in refs:
            ref.pop("compiled_length", None)
        linked_by_target = {t.get("got_target", t["target"]): c.get("got_target", c["target"])
                            for t, c in zip(refs, linked)}
        for h in helpers.values():
            dst = int(h["target"], 16)
            if h["compiled_length"] == h["target_length"]:
                assert not h["non_reloc_diffs"]
                src = int(linked_by_target[h["target"]], 16)
                assert compare(im.body(src), node.body(dst), h["relocations"])["relocation_qualified"]
                if node.frames[dst]["lsda"] is None:
                    h["compiled_unwind"] = im.unwind(src)
                    assert dst == 0x44f4f10
                    compiled, original = im.unwind(src), node.unwind(dst)
                    assert compiled["cie"] == original["cie"]
                    assert compiled["range_and_program"] == original["range_and_program"] + "00000000"
                    assert (compiled["fde_length"], original["fde_length"]) == ("4c000000", "48000000")
                    h["unwind"] = node.unwind(dst)
                else:
                    assert dst == 0x5c54800 and im.frames[src]["lsda"] is not None
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if name + "Action$GT$9serialize" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == len(raw) + 99
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(threshold=175, length=len(control), sha256=digest(control))))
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
        assert {int(h["target"], 16) for h in r["helpers"].values()} == set(destinations(r["name"]))
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"] and not h["non_reloc_diffs"]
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
        print("Threshold 175:", r["control"])
        for dst, src in zip(r["bindings"], r["compiled_bindings"]):
            if "length" in dst:
                print(dst["target"], dst.get("helper", "GOT"), src["length"], dst["length"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged pretty JSON {r['name']}Action::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Locked serde_json. Direct helper length gaps listed in census.",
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
