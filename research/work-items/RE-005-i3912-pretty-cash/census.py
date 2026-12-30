"""RE-005 #3912. Pretty JSON tagged cash payloads, static ELF comparison only."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-pretty-cash-"
TARGETS = {0x44b04c0: ("CWithdraw", 0x36b05b2), 0x44d12a0: ("CDeposit", 0x36b06f5),
           0x44b6a80: ("CUserModify", 0x36b0205), 0x44cc250: ("ConvertToMultiSigUser", 0x36af5bb)}
CALLS = {0x24: (0x471ba50, "serialize_struct"), 0x76: (0x466ce30, "serialize_entry"),
         0xa4: (0x4643540, "serialize_entry"), 0xd2: (0x4648c20, "serialize_entry"),
         0xf8: (0x4713ba0, "serialize_key"), 0x135: (0x43cdf40, "write_u64"),
         0x144: (0x44f4f10, "end"), 0x19b: (0x43bd910, "do_reserve_and_handle")}
GOT = {0x160: (0x64e0b08, 0x5c54800), 0x183: (0x64df730, 0x1680e60)}


def entries(name):
    calls = CALLS.copy()
    if name == "ConvertToMultiSigUser":
        calls[0x77] = calls.pop(0x76)
        calls[0xa5] = calls.pop(0xa4)
        calls[0xd2] = (0x4647370, "serialize_entry")
    elif name == "CUserModify":
        calls[0xd2] = (0x4649840, "serialize_entry")
    return calls


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    assert 0x36aef70 <= start < site + 5 <= node.frames[0x36aef70]["end"]
    block = node.read(start, 100)
    assert block[:4] == bytes.fromhex("4883c708") and block[95] == 0xe8 and pc(block, start, 96) == va
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", "c" + name[1:])):
        assert block[k-3:k] == bytes.fromhex("488d05")
        dst = pc(block, start, k)
        assert node.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def location(image, address):
    length, line, col = struct.unpack("<QII", image.read(address + 8, 16))
    path = image.read(image.relative[address], length)
    assert path.endswith(b"/src/ser.rs")
    return dict(path_sha256=digest(path), line=line, column=col)


def bindings(image, start, rows, name, target):
    body = image.body(start)
    words = {15: name + "Action", 0x64: "signatureChainId", 0x95: "hyperliquidChain",
             0xc3: "wei", 0xe9: "nonce", 0x171: "internal error: entered unreachable code"}
    if name == "ConvertToMultiSigUser":
        words[0x68] = words.pop(0x64)
        words[0x96] = words.pop(0x95)
        del words[0xc3]
        words[0xc0] = "signers"
    elif name == "CUserModify":
        words[0xc3] = "extendLongTermStaking"
    calls = entries(name)
    required = set(words) | {0x178} | set(calls) | set(GOT)
    assert [r["offset"] for r in rows] == sorted(required)
    refs = []
    for r in rows:
        k = r["offset"]
        assert r["width"] == 4 and r["addend"] == -4
        dst = pc(body, start, k)
        ref = dict(offset=k, target=hex(dst))
        if k in words:
            assert r["kind"] == 2
            word = words[k]
            assert image.read(dst, len(word)) == word.encode()
            ref.update(literal=word)
        elif k == 0x178:
            assert r["kind"] == 2
            ref.update(location=location(image, dst))
            if target:
                assert dst == 0x6493ad0 and ref["location"]["line"] == 664 and ref["location"]["column"] == 42
        else:
            if k in GOT:
                assert r["kind"] == 9 and body[k-2:k] == b"\xff\x15"
                helper = "syntax" if k == 0x160 else "panic"
                assert helper in r["symbol"]
                ref.update(helper=helper)
                if target:
                    assert GOT[k] == (dst, image.relative[dst])
                dst = image.relative[dst]
                ref.update(got_target=hex(dst))
            else:
                expected, helper = calls[k]
                assert r["kind"] in (2, 4) and body[k-1] == 0xe8
                assert helper in r["symbol"] and (not target or dst == expected)
                ref.update(helper=helper)
            ref.update(length=len(image.body(dst)), sha256=digest(image.body(dst)),
                       fde=hex(image.frames[dst]["fde"]), lsda=image.frames[dst]["lsda"])
        refs.append(ref)
    return refs


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "220/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = arms.candidate(folder / "225", name)
        target = node.body(va)
        assert len(raw) == len(target) == 424
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
        refs = bindings(node, va, rows, name, True)
        linked = bindings(im, start, rows, name, False)
        for ref, src in zip(refs, linked):
            if "location" in src:
                # Fresh output roots differ. Keep the target path digest and both coordinates.
                del src["location"]["path_sha256"]
            if "helper" in ref:
                ref["compiled_length"] = src["length"]
        # Compare GOT destinations as functions, keeping slot VAs in the bindings.
        helpers = arms.helper_checks(folder, "225", node, [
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
                    assert im.unwind(src) == node.unwind(dst)
                    h["unwind"] = node.unwind(dst)
                else:
                    assert dst == 0x5c54800 and im.frames[src]["lsda"] is not None
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if name + "Action$GT$9serialize" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == 301
        records.append(dict(start=va, end=va+424, name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(threshold=220, length=len(control), sha256=digest(control))))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 424 * len(TARGETS)
    assert [r["start"] for r in doc["records"]] == list(TARGETS)
    for i, r in enumerate(doc["records"]):
        va = r["start"]
        target, rows = node.body(va), r["relocations"]
        assert r["end"] == va + len(target) == va + 424 and r["source_offset"] == 424*i
        raw = blob[424*i:424*(i+1)]
        assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
        assert node.unwind(va) == r["unwind"] and r["target_fde"] == hex(node.frames[va]["fde"])
        assert caller(node, va) == r["caller"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == (
            {d for d, _ in entries(r["name"]).values()} | {d for _, d in GOT.values()})
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"] and not h["non_reloc_diffs"]
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        mask = {x["offset"] + j for x in rows for j in range(4)}
        for j in range(424):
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
        for other in TARGETS:
            if other != va:
                assert not compare(raw, node.body(other), rows)["relocation_qualified"]
        print(hex(va), r["name"], m["raw_equal_bytes"], "/424 raw,", m["equal_non_relocation_bytes"],
              "/356 outside relocations, CFI equal. 424 flips, short body and swapped arm detected.")
        print("Threshold 220:", r["control"])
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
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Specialized formatter probe. Six direct helper length gaps in census.",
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
