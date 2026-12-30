"""RE-005 #3912. Compare the two tagged AgentSetAbstraction routes statically."""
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
WINDOW_PREFIX = "node115-aw-agent-abstraction-"
OWN, REF, FIELD, PRIOR = 0x240e970, 0x240ea80, 0x24596c0, 0x2458130
MAP, ARRAY = 0x25e7670, 0x25e7940
SIZES = {OWN: 264, REF: 283, FIELD: 728, PRIOR: 225, MAP: 713, ARRAY: 713}
NEW = (OWN, REF, FIELD)
LABELS = {OWN: "AgentSetAbstraction owned", REF: "AgentSetAbstraction borrowed",
          FIELD: "Abstraction field owned", PRIOR: "Abstraction field borrowed"}
DEST = {
    OWN: {106: 0x25e8bf0, 126: 0x25e8bf0, 143: 0x5ed60f, 159: FIELD, 248: 0x231e050},
    REF: {62: 0x25e7670, 117: 0x25e8750, 137: 0x25e8750, 159: 0x5ed60f,
          177: PRIOR, 207: 0x25e7940},
    FIELD: {29: 0x25e8bf0, 46: 0x5ed130, **{k: 0x231e050 for k in
            (368, 407, 444, 483, 520, 559, 596, 635, 672, 711)}},
    PRIOR: {32: 0x25e8750, 49: 0x5ed11c, 75: 0x5ed490, 117: 0x5ed220, 136: 0x5ed4fe,
            155: 0x5ed2d8, 174: 0x5ed2cc, 187: 0x25e8750},
}
for helper in (MAP, ARRAY):
    DEST[helper] = {78: 0x25eab50, 226: 0x231dc90, 461: 0x231dc90, 565: 0x231dc90,
                    637: 0x231e050, 670: 0x231e050, 703: 0x231e050}
CALLS = {0x25eab50: "Marker5to_u8", 0x231dc90: "finish_grow", 0x25e8bf0: "write_str", 0x25e8750: "write_str", 0x25e7670: "write_map_len",
         0x25e7940: "write_array_len", 0x231e050: "do_reserve_and_handle",
         FIELD: "serialize_field", PRIOR: "serialize_field"}
TABLES = {0x5ed130: [59, 279, 187, 233, 138], 0x5ed11c: [62, 161, 123, 142, 104]}
TEXT = {0x5ed60f: "abstraction", 0x5ed490: "e", 0x5ed220: "p",
        0x5ed4fe: "z", 0x5ed2d8: "u", 0x5ed2cc: "i"}
WORDS = ["Action", "AgentSetAbstraction", "type", "agentSetAbstraction"]


def caller(node, va):
    dispatcher = {OWN: 0x2bcbbf0, REF: 0x2bce570}[va]
    site = dispatcher + 10254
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
            assert r["kind"] == 2 and r["const"] == text and im.read(dst, len(text)) == text.encode()
            entry.update(literal=text)
        else:
            offsets = [dst + x - start for x in struct.unpack("<5i", im.read(dst, 20))]
            assert r["kind"] == 2 and offsets == TABLES[expected] == r["const"]
            assert all(0 <= x < len(code) for x in offsets)
            entry.update(cases=offsets)
        out.append(entry)
    return out


def objects(path):
    return [item for obj in sorted(path.glob("*.rcgu.o"))
            for item in functions(obj)]


def rebuild(node, folder):
    writer = folder / "writer"
    im = Image(writer / "agent_abstraction")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    built = objects(writer)
    control = sorted((len(b), digest(b)) for s, b, _ in objects(folder / "control")
                     if "AgentSetAbstractionAction$GT$9serialize" in s)
    assert [n for n, _ in control] == [260, 273]
    blob, records = b"", []
    for va, size in SIZES.items():
        marker = "AgentSetAbstractionAction$GT$9serialize" if va in (OWN, REF) else "SerializeStruct$GT$15serialize_field"
        if va in (MAP, ARRAY):
            marker = CALLS[va]
        (sym, body, rows), = [item for item in built if marker in item[0] and len(item[1]) == size]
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
            prefix = "5owned" if va == OWN else "5named"
            wrapper, = [name for name, _, rel in built if prefix in name and
                        any(x["symbol"] == sym and x["kind"] == 4 for x in rel)]
            _, _, refs = next(item for item in built if item[0] == wrapper)
            call = max(x["offset"] for x in refs if x["symbol"] == sym and x["kind"] == 4)
            assert [x["const"] for x in refs if x["offset"] < call and
                    isinstance(x["const"], bytes)][-4:] == [s.encode() for s in WORDS]
            assert pc(im.body(syms[wrapper]), syms[wrapper], call) == start
            record["compiled_caller"] = dict(symbol=wrapper, operand=call, words=WORDS)
        records.append(record)
        blob += body
    return blob, dict(target_sha256=SHA, records=records, control=[list(x) for x in control])


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    records = doc["records"]
    assert [r["start"] for r in records] == list(SIZES) and len(blob) == sum(SIZES.values())
    assert [x[0] for x in doc["control"]] == [260, 273]
    linked = {r["start"]: r["local_start"] for r in records}
    symbols = {r["start"]: r["symbol"] for r in records}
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
        if va == FIELD:
            for off, letter in zip([99, 319, 227, 273, 178], b"eizup", strict=True):
                assert target[off:off+4] == b"\xc6\x04\x31" + bytes([letter])
        placed = bytearray(raw)
        mask = {}
        for row, local in zip(rows, r["compiled"], strict=True):
            k = row["offset"]
            dst = DEST[va][k]
            if dst in CALLS:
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
    print("Two dispatches, both five-entry tables and single-bit and extent controls passed.")
    print("No pointer escape, unmatched lengths", [x[0] for x in doc["control"]])
    for dst in sorted(set(CALLS)-set(SIZES)):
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
            source_kind="Rust serde derive and Abstraction enum specialization, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal function extent, CIE and CFI equal, no LSDA. Dispatch literals, helper destinations and both enum tables checked.",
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
