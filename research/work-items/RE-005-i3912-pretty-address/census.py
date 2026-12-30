"""RE-005 #3912. Pretty JSON tagged address payloads, static ELF comparison only."""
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

WINDOW_PREFIX = "node115-aw-pretty-address-"
TARGETS = {
    0x44c3750: ("TokenDelegate", 0x36af903),
    0x44c5780: ("LinkStakingUser", 0x36afcb4),
    0x44c9b40: ("UserDexAbstraction", 0x36b1279),
    0x44cb700: ("UserPortfolioMargin", 0x36b04e4),
    0x44cece0: ("StakingLinkDisableTradingUser", 0x36b0b0f),
}
DISABLE = "StakingLinkDisableTradingUser"
DELEGATE = "TokenDelegate"
LENGTHS = {name: {DISABLE: 552, DELEGATE: 532}.get(name, 493) for name, _ in TARGETS.values()}
CONTROL = {name: {DISABLE: 424, DELEGATE: 393}.get(name, 347) for name, _ in TARGETS.values()}


def layout(name):
    flag = "isFinalize" if name == "LinkStakingUser" else "enabled"
    words = {17: name + "Action", 101: "signatureChainId", 147: "hyperliquidChain",
             186: "tradingUser" if name == DISABLE else "user"}
    calls = {38: ("serialize_struct", 0x471ba50), 117: ("serialize_entry", 0x466ce30),
             160: ("serialize_entry", 0x4643540), 199: ("serialize_key", 0x4713ba0),
             300: ("encode", 0x3ee7590)}
    if name == DISABLE:
        words[321] = "nonce"
        calls.update({334: ("serialize_key", 0x4713ba0), 398: ("serialize_newtype_struct", 0x43cdf40),
                      539: ("do_reserve_and_handle", 0x43bd910)})
        delta = 26
    elif name == DELEGATE:
        words.update({186: "validator", 325: "wei", 360: "isUndelegate", 395: "nonce"})
        calls.update({338: ("serialize_entry", 0x4648c20), 373: ("serialize_entry", 0x4649840),
                      411: ("serialize_entry", 0x4649af0)})
        delta = 39
    else:
        words.update({321: flag, 356: "nonce"})
        calls.update({334: ("serialize_entry", 0x4649840), 372: ("serialize_entry", 0x4649af0)})
        delta = 0
    calls.update({385+delta: ("end", 0x44f4f10), 413+delta: ("syntax", 0x5c54800),
                  450+delta: ("panic", 0x1680e60), 477+delta: ("do_reserve_and_handle", 0x43bd910)})
    words[432+delta] = "internal error: entered unreachable code"
    return words, calls, 439+delta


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
    words, calls, location = layout(name)
    assert [r["offset"] for r in rows] == sorted([*words, *calls, location])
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
        elif k == location:
            assert r["kind"] == 2 and (not target or dst == 0x6493ad0)
            length = int.from_bytes(image.read(dst+8, 8), "little")
            path = image.read(image.relative[dst], length)
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == bytes.fromhex("980200002a000000")
            ref.update(path_length=length, path_digest=digest(path), line=664, column=42)
        else:
            helper, expected = calls[k]
            if helper in ("syntax", "panic"):
                assert r["kind"] == 9 and body[k-2:k] == bytes.fromhex("ff15")
                assert not target or dst == (0x64e0b08 if helper == "syntax" else 0x64df730)
                dst = image.relative[dst]
                ref.update(got_target=hex(dst))
            else:
                assert r["kind"] == 4 and body[k-1] == 0xe8
            assert helper in r["symbol"] and (not target or dst == expected)
            ref.update(helper=helper, length=len(image.body(dst)), sha256=digest(image.body(dst)),
                       fde=hex(image.frames[dst]["fde"]), lsda=image.frames[dst]["lsda"])
        refs.append(ref)
    return refs


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "245/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = arms.candidate(folder / "250", name)
        target = node.body(va)
        assert len(raw) == len(target) == LENGTHS[name]
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
        refs = bindings(node, va, rows, name, True)
        linked = bindings(im, start, rows, name, False)
        # Compare GOT destinations as functions, keeping slot VAs in the bindings.
        helpers = arms.helper_checks(folder, "250", node, [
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
                if name + "Action$GT$9serialize" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == CONTROL[name]
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(threshold=245, length=len(control), sha256=digest(control))))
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
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            if h["target_length"] == h["compiled_length"]:
                assert not h["non_reloc_diffs"] and not h["linked_diffs"]
                if dst == 0x44f4f10:
                    a, b = h["compiled_unwind"], h["unwind"]
                    assert a["cie"] == b["cie"] and a["range_and_program"] == b["range_and_program"] + "00000000"
                    assert (a["fde_length"], b["fde_length"]) == ("4c000000", "48000000")
                elif dst != 0x5c54800:
                    assert h["unwind"] == h["compiled_unwind"]
            else:
                assert dst in (0x471ba50, 0x466ce30, 0x4643540, 0x4713ba0, 0x3ee7590)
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
        print("Threshold 245:", r["control"])
        assert r["control"]["length"] == CONTROL[r["name"]]
        assert r["control"]["threshold"] == 245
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
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed writer serde_json profile with four inline hints. Direct helper length gaps listed in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--writer-control", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.writer_control:
        raw, negative = rebuild(node, args.writer_control)
        assert raw == bodies.read_bytes()
        h, = [h for h in negative["records"][0]["helpers"].values() if h["target"] == "0x4648c20"]
        assert h["non_reloc_diffs"] == h["linked_diffs"]
        assert len(h["non_reloc_diffs"]) == 31 and h["non_reloc_diffs"][0] == 73
        print("Stock writer control, five arms still agree but wei differs:", json.dumps(h, sort_keys=True))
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
