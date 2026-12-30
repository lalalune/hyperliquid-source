"""RE-005 #3912. Static OrderTypeWire MessagePack comparisons and Tif closure."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-005-user-abstraction-240dc20/census.py"))
Image, SHA, digest, pc, compare, objects = (
    base[k] for k in ("Image", "SHA", "digest", "pc", "compare", "objects")
)
WINDOW_PREFIX = "node115-aw-order-type-"
OWN, REF = 0x25dad80, 0x25db0d0
TOWN, TREF = 0x25da5c0, 0x25da920
SIZES = {OWN: 835, TOWN: 863, REF: 274, TREF: 165}
NEW = (OWN, REF)
LABELS = {OWN: "OrderTypeWire owned", REF: "OrderTypeWire borrowed"}
DEST = {
    OWN: {222: TOWN, 328: 0x2762e40, **{k: 0x231e050 for k in
          (393, 444, 499, 551, 599, 650, 705, 757, 812)}},
    TOWN: {13: 0x5f0024, 133: 0x5f1475, **{k: 0x231e050 for k in
           (404, 452, 501, 549, 598, 646, 695, 743, 792, 840)}},
    REF: {36: 0x5f17fe, 43: 0x5f14f1, 69: 0x2278880, 101: 0x5f14a3, 114: 0x25e8750,
          134: TREF, 152: 0x5f17fe, 159: 0x5f14f6, 188: 0x227bbb0},
    TREF: {26: 0x5f0038, 42: 0x5f145e, 51: 0x5f1475, 64: 0x25e8750, 79: 0x5f1464,
           88: 0x5f1467, 101: 0x25e8750, 116: 0x5f1461, 129: 0x25e8750},
}
CALLS = {TOWN: "Tif$GT$9serialize", TREF: "Tif$GT$9serialize", 0x2762e40: "Trigger$GT$9serialize",
         0x231e050: "do_reserve_and_handle", 0x2278880: "serialize_struct_variant",
         0x227bbb0: "serialize_newtype_variant", 0x25e8750: "write_str"}
TABLES = {0x5f0024: [26, 294, 155, 215, 86], 0x5f0038: [39, 113, 76, 85, 48]}
TEXT = {0x5f17fe: "OrderTypeWire", 0x5f14f1: "limit", 0x5f14a3: "tif", 0x5f14f6: "trigger",
        0x5f145e: "Alo", 0x5f1461: "Ioc", 0x5f1464: "Gtc", 0x5f1467: "FrontendMarket",
        0x5f1475: "LiquidationMarket"}


def caller(node, va):
    wrapper, tail = {OWN: (0x293d490, 0x293d4d4), REF: (0x2940140, 0x294017c)}[va]
    body = node.body(wrapper)
    k = tail - wrapper
    assert body[k] == 0xe9 and pc(body, wrapper, k+1) == va
    if va == OWN:
        assert bytes.fromhex("807e1b01") in body and bytes.fromhex("c6043174") in body
    else:
        assert node.read(pc(body, wrapper, 20), 1) == b"t"
        parent = node.body(0x2893510)
        assert parent[0x2a4] == 0xe8 and pc(parent, 0x2893510, 0x2a5) == wrapper
    return dict(wrapper=hex(wrapper), tail=hex(tail), body=body.hex())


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


def rebuild(node, folder):
    blob, records = b"", []
    for mode, va, tif in (("owned", OWN, TOWN), ("borrowed", REF, TREF)):
        writer = folder / mode
        im = Image(writer / "order")
        syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                if s["st_size"]}
        built = objects(writer)
        parents = [x for x in built if "OrderTypeWire$GT$9serialize" in x[0]]
        if va == REF:
            assert sorted(len(x[1]) for x in parents) == [274, 274]
            (alt, other, rels), = [x for x in parents if x[1][94] == 27]
            control = dict(symbol=alt, body=other.hex(), offsets=[r["offset"] for r in rels])
            parents = [x for x in parents if x[1][94] == 11]
        parent, = [x for x in parents if len(x[1]) == SIZES[va]]
        tif_name, = [r["symbol"] for r in parent[2] if DEST[va][r["offset"]] == tif]
        child, = [item for item in built if item[0] == tif_name]
        for address, (sym, body, rows) in ((va, parent), (tif, child)):
            start = syms[sym]
            target = node.body(address)
            for r in rows:
                if isinstance(r["const"], bytes):
                    r["const"] = r["const"].decode()
            assert compare(im.body(start), target, rows)["relocation_qualified"]
            assert im.unwind(start) == node.unwind(address)
            records.append(dict(start=address, end=address+len(body), symbol=sym, local_start=start,
                                target_fde=hex(node.frames[address]["fde"]), unwind=node.unwind(address),
                                source_offset=len(blob), source_body_sha256=digest(body),
                                target_body_sha256=digest(target), comparison=compare(body, target, rows),
                                bindings=bindings(node, address, address, rows),
                                compiled=bindings(im, start, address, rows, syms), relocations=rows,
                                caller=caller(node, va) if address == va else hex(va)))
            blob += body
    return blob, dict(target_sha256=SHA, records=records, control=control)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    records = doc["records"]
    assert [r["start"] for r in records] == list(SIZES) and len(blob) == sum(SIZES.values())
    control = doc["control"]
    other = bytes.fromhex(control["body"])
    assert other[94] == 27 and node.body(REF)[94] == 11
    assert control["offsets"] == list(DEST[REF])
    assert compare(other, node.body(REF), records[2]["relocations"])["non_relocation_difference_offsets"] == [94]
    print("Wrong writer, same 274 bytes, rejected at +94 (27 vs 11)")
    pos = 0
    for r in records:
        va = r["start"]
        if va in NEW:
            linked, symbols = {}, {}
            assert r["caller"] == caller(node, va)
        else:
            assert linked[va] == r["local_start"] and symbols[va] == r["symbol"]
        n = SIZES[va]
        raw, target = blob[pos:pos+n], node.body(va)
        assert len(target) == n and r["end"] == va+n and r["source_offset"] == pos
        pos += n
        assert r["target_fde"] == hex(node.frames[va]["fde"]) and node.unwind(va) == r["unwind"]
        assert r["source_body_sha256"] == digest(raw) and r["target_body_sha256"] == digest(target)
        rows = r["relocations"]
        assert r["bindings"] == bindings(node, va, va, rows)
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
        for dst in sorted((set(DEST[va].values()) & CALLS.keys()) - set(SIZES)):
            local = next(x for x in r["compiled"] if int(x["destination"], 16) == linked[dst])
            print(hex(dst), CALLS[dst], "local", local["length"], "target", len(node.body(dst)))
    print("Both t field tails, Tif edges, five-case tables, literals, bit flips and extent controls passed.")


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
            source_kind="Rust serde derive and rmp-serde, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal function extent, CIE and CFI equal, no LSDA. Field tail jumps, literals, helper destinations and Tif tables checked.",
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
