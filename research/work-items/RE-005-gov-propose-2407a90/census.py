"""RE-005 #3912. Compare both GovPropose routes statically."""
import argparse
import json
import runpy
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
arms = runpy.run_path(str(HERE.parent / "RE-005-i3912-tagged-order-arms/census.py"))
functions = runpy.run_path(str(HERE.parent / "RE-010-node115-abstraction-field-writer/verify.py"))["functions"]
Image, SHA, digest, pc, compare = (arms[k] for k in ("Image", "SHA", "digest", "pc", "compare"))
WINDOW_PREFIX = "node115-aw-gov-propose-"
REF, OWN = 0x2407a90, 0x2407d40
CAT, NUM, OCAT, ONUM = 0x245b570, 0x2458a00, 0x245a590, 0x2459630
MAP, ARRAY = 0x25e7670, 0x25e7940
SIZES = {REF: 682, CAT: 247, NUM: 133, OCAT: 936, ONUM: 133, MAP: 713, ARRAY: 713, OWN: 989}
NEW = (REF, OCAT, OWN)
LABELS = {OWN: "GovPropose owned", REF: "GovPropose borrowed", CAT: "GovCategory borrowed field", NUM: "GovPropose borrowed u64 field",
          OCAT: "GovCategory owned field", ONUM: "GovPropose owned u64 field"}
DEST = {
    OWN: {109: 0x25e8bf0, 133: 0x25e8bf0, 201: 0x455050, 325: 0x2631340, 398: 0x455a90,
          421: 0x2674b80, 518: 0x25e8bf0, 538: 0x5ed3c6, 551: 0x25e8bf0, 573: 0x25e8bf0,
          595: OCAT, 612: 0x5ed1a3, 628: ONUM,
          **{k: 0x231e050 for k in (736, 772, 808, 851, 896, 936, 972)}},
    REF: {62: MAP, 120: 0x25e8750, 144: 0x25e8750, 171: 0x455050, 184: 0x25e8750,
          216: 0x285f320, 245: 0x455a90, 258: 0x25e8750, 276: 0x5ec7f0,
          292: 0x5f3ef8, 320: ARRAY, 424: 0x5f3f04, 433: 0x5f3f0b, 442: 0x5f3efd,
          455: 0x25e8750, 475: 0x5ed3c1, 488: 0x25e8750, 514: 0x25e8750, 538: 0x5ed3c6,
          551: 0x25e8750, 577: 0x25e8750, 605: CAT, 623: 0x5ed1a3, 641: NUM},
    CAT: {24: 0x459690, 37: 0x25e8750, 54: 0x5ed154, 80: 0x5ed465, 93: 0x25e8750,
          141: 0x5ed47e, 160: 0x5ed487, 173: 0x25e8750, 202: 0x5ed470, 215: 0x25e8750},
    NUM: {46: 0x25e8750, 68: 0x25e9c70},
    OCAT: {83: 0x5ed144, 99: 0x5ed144, **{k: 0x231e050 for k in
           (450, 501, 553, 604, 656, 707, 759, 810, 862, 913)}},
    ONUM: {46: 0x25e8bf0, 68: 0x25e9f10},
}
for helper in (MAP, ARRAY):
    DEST[helper] = {78: 0x25eab50, 226: 0x231dc90, 461: 0x231dc90, 565: 0x231dc90,
                    637: 0x231e050, 670: 0x231e050, 703: 0x231e050}
CALLS = {OCAT: "serialize_field", ONUM: "serialize_field", 0x2631340: "serialize_uint",
         0x2674b80: "ChainKind", 0x25eab50: "Marker5to_u8", 0x231dc90: "finish_grow", 0x285f320: "U256",
         0x25e9c70: "write_uint", 0x25e8750: "write_str", 0x25e7670: "write_map_len",
         0x25e7940: "write_array_len", 0x231e050: "do_reserve_and_handle",
         0x25e8bf0: "write_str", 0x25e9f10: "write_uint", CAT: "serialize_field", NUM: "serialize_field"}
TABLES = {0x5ec7f0: [289, 439, 421, 430], 0x5ed154: [67, 189, 128, 147],
          0x5ed144: [112, 321, 187, 252]}
TEXT = {0x455050: "signatureChainId", 0x455a90: "hyperliquidChain", 0x5ed3c1: "title",
        0x5ed3c6: "description", 0x5ed1a3: "nonce", 0x5f3ef8: "Local", 0x5f3f04: "Testnet",
        0x5f3f0b: "Mainnet", 0x5f3efd: "Sandbox", 0x459690: "category", 0x5ed465: "accelerated",
        0x5ed470: "constitutional", 0x5ed47e: "ecosystem", 0x5ed487: "electoral"}
WORDS = ["Action", "GovPropose", "type", "govPropose"]


def caller(node, va):
    dispatcher = {OWN: 0x2bcbbf0, REF: 0x2bce570}[va]
    site = dispatcher + 3934
    assert node.frames[dispatcher]["end"] >= site+5
    block = node.read(site-101, 106)
    assert block[:4].hex() == "4883c608" and block[101] == 0xe8 and pc(block, site-101, 102) == va
    literals = {}
    for i, word in enumerate(WORDS):
        k = 4 + i*21
        assert block[k:k+3].hex() == "488d05"
        dst = pc(block, site-101, k+3)
        assert node.read(dst, len(word)) == word.encode()
        assert int.from_bytes(block[k+17:k+21], "little") == len(word)
        literals[word] = hex(dst)
    return dict(dispatcher=hex(dispatcher), site=hex(site), raw=block.hex(), literals=literals)


def bindings(im, start, va, rows, local=None):
    code = im.body(start)
    assert [r["offset"] for r in rows] == list(DEST[va])
    out = []
    for r in rows:
        k = r["offset"]
        expected = DEST[va][k]
        dst = pc(code, start, k)
        if local is None:
            assert dst == expected
        assert (r["width"], r["addend"]) == (4, -4)
        entry = dict(offset=k, destination=hex(dst))
        if expected in CALLS:
            assert code[k-1] == 0xe8 and r["kind"] == 4 and CALLS[expected] in r["symbol"]
            if local is not None:
                assert local[r["symbol"]] == dst
            entry.update(length=len(im.body(dst)), sha256=digest(im.body(dst)))
        elif expected in TEXT:
            text = TEXT[expected]
            assert r["kind"] == 2 and r["const"].startswith(text) and im.read(dst, len(text)) == text.encode()
            entry.update(literal=text)
        else:
            offsets = [dst + x - start for x in struct.unpack("<%di" % len(TABLES[expected]), im.read(dst, 4*len(TABLES[expected])))]
            assert r["kind"] == 2 and offsets == TABLES[expected] == r["const"]
            assert all(0 <= x < len(code) for x in offsets)
            entry.update(cases=offsets)
        out.append(entry)
    return out


def objects(path):
    return [item for obj in sorted(path.glob("*.rcgu.o"))
            for item in functions(obj)]


def rebuild(node, folder):
    writer = folder / "borrowed"
    im = Image(writer / "gov_propose")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    built = objects(writer)
    control = {}
    for mode, tag, va, n in (("single", "5named", REF, 670), ("owned", "5owned", OWN, 882)):
        other = objects(folder / mode)
        sym, body, rels = next(item for item in other if "GovProposeAction$GT$9serialize" in item[0]
                                and len(item[1]) == n)
        assert mode == "single" or any(tag in name and any(x["symbol"] == sym and x["kind"] == 4 for x in rel)
                   for name, _, rel in other)
        control[mode] = dict(target=hex(va), target_size=len(node.body(va)), size=n, symbol=sym,
                             body=body.hex(), sha256=digest(body), caller=caller(node, va))
    # Identify the two u64 specializations by their callers, never by size alone.
    fields = {}
    for size, targets in ((682, (CAT, NUM)), (780, (OCAT, ONUM))):
        parent, body, sites = next(x for x in built if "GovProposeAction$GT$9serialize" in x[0]
                                   and len(x[1]) == size)
        edges = [x for x in sites if "15serialize_field" in x["symbol"]]
        for target, edge in zip(targets, edges, strict=True):
            k = edge["offset"]
            assert edge["kind"] == 4 and body[k-1] == 0xe8
            assert pc(im.body(syms[parent]), syms[parent], k) == syms[edge["symbol"]]
            fields[target] = edge["symbol"]
        if size == 780:
            control["sibling"] = dict(symbol=parent, size=size, sha256=digest(body), body=body.hex(),
                                      edges=edges, caller=caller(node, OWN))
    blob, records = b"", []
    for va, size in SIZES.items():
        marker = "GovProposeAction$GT$9serialize" if va in (OWN, REF) else "SerializeStruct$GT$15serialize_field"
        if va == OWN:
            # Separate explicit writer build, with independent symbol addresses.
            im = Image(folder / "explicit/gov_propose")
            syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                    if s["st_size"]}
            built = objects(folder / "explicit")
            marker = "GovProposeAction$GT$6encode"
        if va in (MAP, ARRAY):
            marker = CALLS[va]
        (sym, body, rows), = [item for item in built if marker in item[0] and len(item[1]) == size
                              and (va not in fields or item[0] == fields[va])]
        start = syms[sym]
        for r in rows:
            if isinstance(r["const"], bytes):
                r["const"] = r["const"].decode()
        target = node.body(va)
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
        record = dict(start=va, end=va+size, symbol=sym, local_start=start,
                      target_fde=hex(node.frames[va]["fde"]), unwind=node.unwind(va),
                      source_offset=len(blob), source_body_sha256=digest(body),
                      target_body_sha256=digest(target), comparison=compare(body, target, rows),
                      bindings=bindings(node, va, va, rows), compiled=bindings(im, start, va, rows, syms),
                      relocations=rows)
        if va in (OWN, REF):
            record["caller"] = caller(node, va)
            prefix = "6tagged" if va == OWN else "5named"
            wrapper, = [name for name, _, rel in built if prefix in name and
                        any(x["symbol"] == sym and x["kind"] == 4 for x in rel)]
            _, _, refs = next(item for item in built if item[0] == wrapper)
            call = max(x["offset"] for x in refs if x["symbol"] == sym and x["kind"] == 4)
            literals = [x for x in refs if x["offset"] < call and isinstance(x["const"], bytes)][-4:]
            for word, rel in zip(WORDS, literals, strict=True):
                lit = pc(im.body(syms[wrapper]), syms[wrapper], rel["offset"])
                assert rel["const"].startswith(word.encode()) and im.read(lit, len(word)) == word.encode()
            assert pc(im.body(syms[wrapper]), syms[wrapper], call) == start
            record["compiled_caller"] = dict(symbol=wrapper, operand=call, words=WORDS)
        if va == OWN:
            category = next(r for r in record["compiled"] if r["offset"] == 595)
            prior = next(r for r in records if r["start"] == OCAT)
            cat_start = int(category["destination"], 16)
            assert im.unwind(cat_start) == node.unwind(OCAT)
            assert compare(im.body(cat_start), node.body(OCAT), prior["relocations"])["relocation_qualified"]
            record["category_bindings"] = bindings(im, cat_start, OCAT, prior["relocations"], syms)
        records.append(record)
        blob += body
    return blob, dict(target_sha256=SHA, records=records, control=control)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    records = doc["records"]
    assert [r["start"] for r in records] == list(SIZES) and len(blob) == sum(SIZES.values())
    for mode, va, size in (("single", REF, 670), ("owned", OWN, 882)):
        c = doc["control"][mode]
        bad = bytes.fromhex(c["body"])
        assert c["sha256"] == digest(bad) and len(bad) == size == c["size"]
        assert c["caller"] == caller(node, va) and c["target"] == hex(va)
        assert c["target_size"] == len(node.body(va)) != size
        print(mode, "unmatched", size, "target", hex(va), c["target_size"])
    sibling = doc["control"]["sibling"]
    raw = bytes.fromhex(sibling["body"])
    assert digest(raw) == sibling["sha256"] and len(raw) == sibling["size"] == 780
    assert sibling["caller"] == caller(node, OWN)
    parent = node.body(OWN)
    assert len(parent) == 989
    for k, edge, va in zip((0x253, 0x274), sibling["edges"], (OCAT, ONUM), strict=True):
        assert parent[k-1] == 0xe8 and pc(parent, OWN, k) == va
        assert edge["symbol"] == next(r["symbol"] for r in records if r["start"] == va)
        assert raw[edge["offset"]-1] == 0xe8
    assert pc(parent, OWN, 0x264) == 0x5ed1a3
    print("Derived owned parent unmatched in shared build", len(raw), "/", len(parent))
    linked = {r["start"]: r["local_start"] for r in records}
    symbols = {r["start"]: r["symbol"] for r in records}
    explicit = {}
    pos = 0
    for r in records:
        va = r["start"]
        n = SIZES[va]
        raw, target = blob[pos:pos+n], node.body(va)
        assert len(target) == n and r["end"] == va+n and r["source_offset"] == pos
        pos += n
        assert r["target_fde"] == hex(node.frames[va]["fde"]) and node.unwind(va) == r["unwind"]
        assert r["source_body_sha256"] == digest(raw) and r["target_body_sha256"] == digest(target)
        rows = r["relocations"]
        assert r["bindings"] == bindings(node, va, va, rows)
        if va in (OWN, REF):
            assert r["caller"] == caller(node, va) and r["compiled_caller"]["words"] == WORDS
        placed = bytearray(raw)
        mask = {}
        for row, local in zip(rows, r["compiled"], strict=True):
            k = row["offset"]
            dst = DEST[va][k]
            if dst in CALLS and va == OWN:
                assert explicit.setdefault(dst, local)["destination"] == local["destination"]
            elif dst in CALLS:
                assert linked.setdefault(dst, int(local["destination"], 16)) == int(local["destination"], 16)
                assert symbols.setdefault(dst, row["symbol"]) == row["symbol"]
            assert raw[k:k+4] == bytes(4)
            struct.pack_into("<i", placed, k, dst-va-k-4)
            mask.update({j: k for j in range(k, k+4)})
        assert placed == target
        result = compare(raw, target, rows)
        assert result == r["comparison"] and result["relocation_qualified"]
        for i in range(n):
            bad = bytearray(target)
            bad[i] ^= 1
            assert compare(raw, bad, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                assert pc(bad, va, mask[i]) != DEST[va][mask[i]]
        for bad in (raw[:-1], raw+b"\0"):
            try:
                compare(bad, target, rows)
            except ValueError:
                continue
            raise AssertionError("extent mutation accepted")
        print(hex(va), r["target_fde"], result["raw_equal_bytes"], "/", n,
              "raw,", n-len(mask), "fixed,", len(rows), "fields, CFI equal",
              "(prior)" if va not in NEW else "(candidate)")
    owned = next(r for r in records if r["start"] == OWN)
    assert explicit[OCAT]["length"] == SIZES[OCAT]
    for row in owned["category_bindings"]:
        if "cases" in row:
            assert row["cases"] == TABLES[0x5ed144]
        else:
            assert row["destination"] == explicit[0x231e050]["destination"]
    assert len({symbols[x] for x in (CAT, NUM, OCAT, ONUM)}) == 4
    # The nonce pair differs at the writer flag displacement as well as both calls.
    ref, own = node.body(NUM), node.body(ONUM)
    assert [i for i in range(133) if not (46 <= i < 50 or 68 <= i < 72) and ref[i] != own[i]] == [29]
    assert (ref[29], own[29]) == (11, 27)
    cat = node.body(OCAT)
    assert cat[60:68] == b"category"
    assert cat[158:166] + cat[175:178] == b"accelerated"
    assert cat[233:241] == b"ecosyste" and cat[298:306] == b"electora"
    assert cat[382:390] + cat[369:375] == b"constitutional"
    print("Two dispatches, chain and both category tables, nonce pair and mutation controls passed.")
    for dst in sorted(explicit):
        print("explicit", hex(dst), CALLS[dst], "local", explicit[dst]["length"], "target", len(node.body(dst)))
    for dst in sorted(set(linked)-set(SIZES)):
        local = next(x for r in records for x in r["compiled"] if int(x["destination"], 16) == linked[dst])
        print(hex(dst), CALLS[dst], "local", local["length"], "target", len(node.body(dst)))


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        if va not in NEW:
            continue
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"MessagePack {LABELS[va]} ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="Rust serde derive and explicit tagged serializer, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal function extent, CIE and CFI equal, no LSDA. Dispatch literals, helper destinations and enum tables checked.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    print("RE-005 #3912", SHA)
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
