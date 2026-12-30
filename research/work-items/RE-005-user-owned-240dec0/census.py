"""RE-005 #3912. Compare the owned UserSetAbstraction route statically."""
import argparse
import json
import runpy
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-005-user-abstraction-240dc20/census.py"))
Image, SHA, digest, pc, compare, caller, objects, WORDS, OWN = (
    base[k] for k in ("Image", "SHA", "digest", "pc", "compare", "caller", "objects", "WORDS", "OWN")
)
WINDOW_PREFIX = "node115-aw-user-owned-"
FIELD = 0x24596c0
SIZES = {OWN: 1026, FIELD: 728}
NEW = (OWN,)
LABELS = {OWN: "UserSetAbstraction owned"}
DEST = {
    OWN: {109: 0x25e8bf0, 133: 0x25e8bf0, 201: 0x455050, 324: 0x2631340, 397: 0x455a90,
          420: 0x2674b80, 539: 0x64e4d08, 550: 0x25e8bf0, 571: 0x5ed60f, 587: FIELD,
          607: 0x5ed1a3, 620: 0x25e8bf0, 641: 0x25e9f10, **{k: 0x231e050 for k in
          (761, 797, 833, 876, 921, 964, 1006)}},
    FIELD: {29: 0x25e8bf0, 46: 0x5ed130, **{k: 0x231e050 for k in
            (368, 407, 444, 483, 520, 559, 596, 635, 672, 711)}},
}
CALLS = {0x25e8bf0: "write_str", 0x2631340: "serialize_uint", 0x2674b80: "ChainKind",
         FIELD: "serialize_field", 0x25e9f10: "write_uint", 0x231e050: "do_reserve_and_handle"}
TABLES = {0x5ed130: [59, 279, 187, 233, 138]}
TEXT = base["TEXT"]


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
        elif expected == 0x64e4d08:
            assert r["kind"] == 9 and "to_hex_raw" in r["symbol"] and code[k-2:k] == bytes.fromhex("ff15")
            resolved = im.relative[dst]
            assert resolved == (0x2eabb50 if local is None else local[r["symbol"]])
            entry.update(resolved=hex(resolved), length=len(im.body(resolved)), sha256=digest(im.body(resolved)))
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


def rebuild(node, folder):
    writer = folder / "tuned"
    im = Image(writer / "user_abstraction")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    built = objects(writer)
    control = {}
    for mode, tag, va, n in (("owned", "5owned", OWN, 912),):
        other = objects(folder / mode)
        sym, body, rels = next(item for item in other if "UserSetAbstractionAction$GT$9serialize" in item[0]
                                and len(item[1]) == n)
        assert any(tag in name and any(x["symbol"] == sym and x["kind"] == 4 for x in rel)
                   for name, _, rel in other)
        control[mode] = dict(target=hex(va), target_size=len(node.body(va)), size=n, symbol=sym,
                             body=body.hex(), sha256=digest(body), caller=caller(node, va))
    blob, records = b"", []
    for va, size in SIZES.items():
        marker = "UserSetAbstractionAction$GT$9serialize" if va == OWN else "SerializeStruct$GT$15serialize_field"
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
        if va == OWN:
            record["caller"] = caller(node, va)
            prefix = "5owned"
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
        records.append(record)
        blob += body
    return blob, dict(target_sha256=SHA, records=records, control=control)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    records = doc["records"]
    assert [r["start"] for r in records] == list(SIZES) and len(blob) == sum(SIZES.values())
    for mode, va, size in (("owned", OWN, 912),):
        c = doc["control"][mode]
        bad = bytes.fromhex(c["body"])
        assert c["sha256"] == digest(bad) and len(bad) == size == c["size"]
        assert c["caller"] == caller(node, va) and c["target"] == hex(va)
        assert c["target_size"] == len(node.body(va)) != size
        print(mode, "unmatched", size, "target", hex(va), c["target_size"])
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
        if va == OWN:
            assert r["caller"] == caller(node, va) and r["compiled_caller"]["words"] == WORDS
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
        if va == OWN:
            assert b"user" in raw and b"user" in target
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
    print("Dispatch, five-case abstraction table and single-bit and extent controls passed.")
    got = next(x for x in records[0]["compiled"] if "resolved" in x)
    print("0x64e4d08 -> 0x2eabb50 to_hex_raw local", got["length"], "target", len(node.body(0x2eabb50)))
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
            source_kind="Rust serde derive and owned writer, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal function extent, CIE and CFI equal, no LSDA. Dispatch literals, helper destinations and abstraction table checked.",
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
