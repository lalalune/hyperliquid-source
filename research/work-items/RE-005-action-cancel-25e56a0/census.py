"""RE-005 #3912. Compact JSON Cancel, static ELF comparison only."""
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

WINDOW_PREFIX = "node115-aw-compact-cancel-"
VA = 0x25e56a0
TARGETS = {VA: ("Cancel", 0x2bd21ee)}
LENGTHS = {"Cancel": 565}


def layout(name):
    if not (name == "Cancel"):
        raise AssertionError()
    words = {34: "CancelAction", 186: "cancels", 290: "f"}
    calls = {49: ("serialize_struct", 0x26101a0), 199: ("format_escaped_str_contents", 0x25bf330),
             269: ("7records", 0x2525200), 306: ("5entry", 0x259ef80),
             394: ("syntax", 0x5c54800)}
    for pos in (420, 453, 486, 519, 552):
        calls[pos] = ("do_reserve_and_handle", 0x231e050)
    return words, calls, {394: 0x64e0b08}


def compiled_caller(im, va):
    sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if "4arms5write17h" in s.name and s["st_size"]]
    base = sym["st_value"]
    body = im.body(base)
    if not (len(body) == 105 and body[95] == 0xe8 and pc(body, base, 96) == va):
        raise AssertionError()
    if not (body[87:95].hex() == "48897424404889e6"):
        raise AssertionError()
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", "Cancel", "type", "cancel")):
        if not (body[k-3:k] == bytes.fromhex("488d05")):
            raise AssertionError()
        dst = pc(body, base, k)
        if not (im.read(dst, len(word)) == word.encode()):
            raise AssertionError()
        end = k + (17 if k == 7 else 18)
        if not (int.from_bytes(body[end-4:end], "little") == len(word)):
            raise AssertionError()
        refs[word] = hex(dst)
    return dict(site=hex(base+95), literals=refs, block_hex=body.hex())


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    if not (0x2bd0ef0 <= start < site + 5 <= node.frames[0x2bd0ef0]["end"]):
        raise AssertionError()
    block = node.read(start, 100)
    if not (block[:4] == bytes.fromhex("4883c708") and block[95] == 0xe8 and pc(block, start, 96) == va):
        raise AssertionError()
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", "cancel")):
        if not (block[k-3:k] == bytes.fromhex("488d05")):
            raise AssertionError()
        dst = pc(block, start, k)
        if not (node.read(dst, len(word)) == word.encode()):
            raise AssertionError()
        end = k + (17 if k == 7 else 18)
        if not (int.from_bytes(block[end-4:end], "little") == len(word)):
            raise AssertionError()
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def bindings(image, start, rows, name, target):
    body = image.body(start)
    words, calls, slots = layout(name)
    if not ([r["offset"] for r in rows] == sorted([*words, *calls])):
        raise AssertionError()
    refs = []
    for r in rows:
        k = r["offset"]
        if not (r["width"] == 4 and r["addend"] == -4):
            raise AssertionError()
        dst = pc(body, start, k)
        ref = dict(offset=k, target=hex(dst))
        if k in words:
            word = words[k]
            if not (r["kind"] == 2 and image.read(dst, len(word)) == word.encode()):
                raise AssertionError()
            ref.update(literal=word)
        else:
            helper, expected = calls[k]
            if k in slots:
                if not (r["kind"] == 9 and body[k-2:k] == bytes.fromhex("ff15")):
                    raise AssertionError()
                if not (not target or dst == slots[k]):
                    raise AssertionError()
                dst = image.relative[dst]
                ref.update(got_target=hex(dst))
            else:
                if not (r["kind"] == 4 and body[k-1] == 0xe8):
                    raise AssertionError()
            if not (helper in r["symbol"] and (not target or dst == expected)):
                raise AssertionError()
            ref.update(helper=helper, length=len(image.body(dst)), sha256=digest(image.body(dst)),
                       fde=hex(image.frames[dst]["fde"]), lsda=image.frames[dst]["lsda"])
        refs.append(ref)
    return refs


def controls(node, folder):
    im, va, _, raw, rows = candidate(folder / "direct", "CancelAction")
    if not (len(raw) == 866 and raw[267:275].hex() == "4c8b63084c8b6b10"):
        raise AssertionError()
    if not (raw[295:299].hex() == "c604305b"):
        raise AssertionError()
    if not (all("7records" not in r["symbol"] for r in rows)):
        raise AssertionError()
    return dict(length=len(raw), sha256=digest(raw), vector_loads=raw[267:275].hex(),
                linked_sha256=digest(im.body(va)), open_array=raw[295:299].hex())


def rebuild(node, folder):
    blob, records = bytearray(), []
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", layout(name)[0][34])
        target = node.body(va)
        if not (len(raw) == len(target) == LENGTHS[name]):
            raise AssertionError()
        metrics = compare(raw, target, rows)
        if not (metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]):
            raise AssertionError()
        if not (im.unwind(start) == node.unwind(va)):
            raise AssertionError()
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
                if not (helpers[hex(dst)]["linked_start"] == hex(addr)):
                    raise AssertionError()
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
        child = im.body(pc(im.body(start), start, 269))
        if not (child[14:22].hex() == "4c8b6e084c8b7610"):
            raise AssertionError()
        helpers["0x2525200"]["vector_loads"] = child[14:22].hex()
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), compiled_caller=compiled_caller(im, start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=controls(node, folder)))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    if not (doc["target_sha256"] == SHA and len(blob) == sum(LENGTHS.values())):
        raise AssertionError()
    if not ([r["start"] for r in doc["records"]] == list(TARGETS)):
        raise AssertionError()
    offset = 0
    for r in doc["records"]:
        va = r["start"]
        target, rows = node.body(va), r["relocations"]
        if not (r["end"] == va + len(target) == va + LENGTHS[r["name"]] and r["source_offset"] == offset):
            raise AssertionError()
        raw = blob[offset:offset+len(target)]
        offset += len(target)
        if not (digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]):
            raise AssertionError()
        if not (node.unwind(va) == r["unwind"] and r["target_fde"] == hex(node.frames[va]["fde"])):
            raise AssertionError()
        if not (set(r["compiled_caller"]["literals"]) == set(r["caller"]["literals"])):
            raise AssertionError()
        if not (caller(node, va) == r["caller"] and r["name"] == TARGETS[va][0]):
            raise AssertionError()
        if not (bindings(node, va, rows, r["name"], True) == r["bindings"]):
            raise AssertionError()
        if not ({int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}):
            raise AssertionError()
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            if not (h["target_sha256"] == digest(node.body(dst))):
                raise AssertionError()
            if not (h["target_length"] == len(node.body(dst))):
                raise AssertionError()
            if "relocations" in h:
                expected = []
                if not (h["non_reloc_diffs"] == h["linked_diffs"] == expected):
                    raise AssertionError()
            else:
                if not (h["compiled_length"] != h["target_length"]):
                    raise AssertionError()
            if "unwind" in h:
                if not (node.unwind(dst) == h["unwind"]):
                    raise AssertionError()
            print(hex(dst), "build and node sizes", h["compiled_length"], h["target_length"],
                  "unmasked differences", h.get("non_reloc_diffs", "unequal lengths"),
                  "CFI", "open" if "unwind" not in h else
                  ("equal" if h["unwind"] == h["compiled_unwind"] else "different"))
        m = compare(raw, target, rows)
        if not (m == r["comparison"] and m["relocation_qualified"]):
            raise AssertionError()
        mask = {x["offset"] + j for x in rows for j in range(4)}
        for j in range(len(raw)):
            damaged = bytearray(target)
            damaged[j] ^= 1
            if not (compare(raw, damaged, rows)["relocation_qualified"] == (j in mask)):
                raise AssertionError()
            if j in mask:
                k, = [x["offset"] for x in rows if x["offset"] <= j < x["offset"] + 4]
                if not (pc(damaged, va, k) != pc(target, va, k)):
                    raise AssertionError()
        try:
            compare(raw[:-1], target, rows)
        except ValueError:
            pass
        else:
            raise AssertionError("short extent accepted")
        print(hex(va), r["name"], m["raw_equal_bytes"], "/", len(raw), "raw,",
              m["equal_non_relocation_bytes"], "/", len(raw)-len(mask),
              "outside relocations, CFI equal. One bit flipped per byte. Truncation rejected.")
        if not (target[13:31].hex() == "0fb66f184080fd0141b8020000004983d800"):
            raise AssertionError()
        if not (target[101:104].hex() == "a8010f"):
            raise AssertionError()
        if not (target[262:268].hex() == "4c89f74889de"):
            raise AssertionError()
        if not (target[273:283].hex() == "4885c075554084ed742f"):
            raise AssertionError()
        if not (target[283:287].hex() == "4883c318"):
            raise AssertionError()
        if not (node.body(0x2525200)[17:25].hex() == "4c8b76084c8b6610"):
            raise AssertionError()
        if not (r["control"]["length"] == 866):
            raise AssertionError()
        print("Direct vector control", r["control"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged compact JSON {layout(r['name'])[0][34]}::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, conditional f and outlined vector of cancels. Helper gaps in census.",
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
        if not (a.resolve() != b.resolve()):
            raise AssertionError()
        blob, doc = rebuild(node, a)
        if not ((blob, doc) == rebuild(node, b)):
            raise AssertionError()
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n")
        saved = json.loads(census.read_text())
        if not (blob == bodies.read_bytes() and replay_key(doc) == replay_key(saved)):
            raise AssertionError()
        if doc != saved:
            print("Rust symbol hash suffixes differ from saved run")

    verify(node, bodies.read_bytes(), json.loads(census.read_text()))
