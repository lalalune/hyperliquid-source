"""RE-005 #3912. Compact JSON send variants, static ELF comparison only."""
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

WINDOW_PREFIX = "node115-aw-compact-send-"
SEND, AGENT, SPOT = "SendAsset", "AgentSendAsset", "SpotSend"
TARGETS = {0x2407020: (SEND, 0x2bd17b1), 0x240a260: (AGENT, 0x2bd1c9d),
           0x24139e0: (SPOT, 0x2bd2ea8)}
LENGTHS = {SEND: 583, AGENT: 485, SPOT: 436}
WIRE = {SEND: "sendAsset", AGENT: "agentSendAsset", SPOT: "spotSend"}
MARKER = {SEND: "5asset", AGENT: "5agent", SPOT: "4spot"}
CONTROL = {SEND: 506, AGENT: 426, SPOT: 386}


def selector(name):
    # The shorter SendAssetAction is also a suffix of AgentSendAssetAction.
    return str(len(name)+6) + name + "Action"


def fields(name):
    # Literal operand, callee operand, key, callee, offset in payload.
    rows = []
    if name != AGENT:
        at = 72 if name == SPOT else 144
        rows.extend([(101 if name == SPOT else 104, 116 if name == SPOT else 119,
                      "signatureChainId", 0x2591d90, at),
                     (143 if name == SPOT else 149, 158 if name == SPOT else 164,
                      "hyperliquidChain", 0x25ba940, at+40)])
    keys = ["destination", "sourceDex", "destinationDex", "token", "amount", "fromSubAccount"]
    pairs = {SEND: [(187,205),(236,251),(282,297),(328,343),(374,389),(420,435)],
             AGENT: [(97,115),(142,157),(184,199),(230,245),(276,291),(322,337)],
             SPOT: [(181,199),(230,245),(276,291)]}
    if name == SPOT:
        keys = ["destination", "token", "amount"]
    for i, ((key, call), label) in enumerate(zip(pairs[name], keys, strict=True)):
        rows.append((key, call, label, 0x2594450, 24*i))
    rows.append({SEND: (465,483,"nonce",0x2590e90,176),
                 AGENT: (367,385,"nonce",0x2590e90,144),
                 SPOT: (318,336,"time",0x2590e90,104)}[name])
    return rows


def layout(name):
    n = LENGTHS[name]
    words = {11: name + "Action", n-52: "}"}
    calls = {32: ("serialize_struct", 0x26101a0), n-42: ("write_part", 0x2317660),
             n-10: ("syntax", 0x5c54800)}
    for k, j, label, dest, _ in fields(name):
        words[k] = label
        calls[j] = ("5entry", dest)
    return words, calls, {n-10: 0x64e0b08}


def projections(body, name, control=False):
    """Check the base register, field lengths and tag guards independently."""
    assert body[5:8].hex() == "4889fb"
    rows = fields(name)
    assert body[25:31] == bytes([0x41, 0xb8]) + len(rows).to_bytes(4, "little")
    for i, (k, call, key, _, offset) in enumerate(rows):
        assert body[k-3:k].hex() == "488d35"
        assert body[k+9:k+14] == b"\xba" + len(key).to_bytes(4, "little")
        if i == len(rows)-1 or not offset:
            assert body[call-4:call-1].hex() == "4889d9"
            if offset:
                op = bytes.fromhex("4883c3") + bytes([offset]) if offset < 128 else (
                    bytes.fromhex("4881c3") + offset.to_bytes(4, "little"))
                assert body[k-3-len(op):k-3] == op
        else:
            op = bytes.fromhex("488d4b") + bytes([offset]) if offset < 128 else (
                bytes.fromhex("488d8b") + offset.to_bytes(4, "little"))
            assert body[k-3-len(op):k-3] == op
        assert body[call-1] == 0xe8
        tests = body[call+4:call+7] == bytes.fromhex("4885c0")
        assert tests != control
        if control:
            return
        branch = call+7
        if body[branch] == 0x75:
            dest = branch+2+int.from_bytes(body[branch+1:branch+2], "little", signed=True)
        else:
            assert body[branch:branch+2] == bytes.fromhex("0f85")
            dest = pc(body, 0, branch+2)
        assert dest == 50


def caller(im, va, name, target):
    if target:
        site = TARGETS[va][1]
        start = site - 95
        assert 0x2bd0ef0 <= start < site + 5 <= im.frames[0x2bd0ef0]["end"]
        block = im.read(start, 100)
        assert block[:4] == bytes.fromhex("4883c708")
    else:
        marker = "4arms" + MARKER[name] + "17h"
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
    words, calls, slots = layout(name)
    assert [r["offset"] for r in rows] == sorted([*words, *calls])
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
    im, va, _, raw, rows = candidate(folder / "map", selector(name))
    assert len(raw) == CONTROL[name]
    projections(raw, name, control=True)
    return dict(length=len(raw), sha256=digest(raw), linked_sha256=digest(im.body(va)),
                first_result=raw[fields(name)[0][1]+4:fields(name)[0][1]+9].hex())


def rebuild(node, folder):
    blob, records = bytearray(), []
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", selector(name))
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
            if ref["helper"] == "5entry":
                local, = arms.helper_checks(folder, "ordinary", im, [dict(info, target=hex(addr))], [row]).values()
                assert not local["non_reloc_diffs"] and local["object_sha256"] == h["object_sha256"]
                h["entry_relocations"] = local["relocations"]
            helpers[hex(dst)] = h
            h["linked_start"] = hex(addr)
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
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
                expected = []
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
        projections(target, r["name"])
        assert r["control"]["length"] == CONTROL[r["name"]]
        print("Map entry control", r["control"])
    sharing = {}
    for r in doc["records"]:
        for ref, built in zip(r["bindings"], r["compiled_bindings"], strict=True):
            if ref.get("helper") == "5entry":
                assert sharing.setdefault(ref["target"], built["target"]) == built["target"]
    assert len(set(sharing.values())) == len(sharing) == 4
    print("Shared entry destinations", sharing)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged compact JSON {layout(r['name'])[0][11]}::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, outlined struct entries, checked result edges and four shared destinations. Helper gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def replay_key(doc):
    """Keep helper identity and sharing while abstracting Rust symbol disambiguators."""
    out = json.loads(json.dumps(doc))
    seen = {}
    entries = {}
    for record in out["records"]:
        # A different ordering of the four entry monomorphizations moves
        # their code and FDEs. Preserve the objects, relocation tables,
        # unwind programs and one-to-one binding to the original callees.
        for ref, linked in zip(record["bindings"], record["compiled_bindings"], strict=True):
            if ref.get("helper") != "5entry":
                continue
            helper = record["helpers"][ref["target"]]
            assert helper["linked_start"] == linked["target"]
            assert helper["compiled_length"] == linked["length"] and helper["entry_relocations"]
            addr = int(linked.pop("target"), 16)
            entry = (addr, int(linked.pop("fde"), 16), linked["length"], linked.pop("sha256"))
            assert entries.setdefault(ref["target"], entry) == entry
        for key in entries:
            if key in record["helpers"]:
                record["helpers"][key].pop("linked_start")
        # The negative control's resolved operands also move. Its raw hash
        # and first result instruction must remain identical.
        record["control"].pop("linked_sha256")
        for row in record["relocations"]:
            sym = row["symbol"]
            if sym.startswith(".text._ZN") and re.search(r"17h[0-9a-f]{16}E$", sym):
                # Distinct instances of one generic must remain distinct in the same order.
                row["symbol"] = (sym[:-20], seen.setdefault(sym, len(seen)))
    starts = sorted(entries.values())
    assert len(starts) == 4
    for a, b in zip(starts, starts[1:]):
        assert a[0] + ((a[2]+15) & ~15) == b[0] and a[1] < b[1]
    out["entry_base"] = starts[0][:2]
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
            print("Rust disambiguators or entry order differ from saved run")

    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
