"""RE-005 #3912. Verify two compact cancellation sequence writers statically."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-005-hip3-caps-253e360/census.py"))
Image, SHA, digest, pc, compare, objects, operands, memcpy = (
    base[k] for k in ("Image", "SHA", "digest", "pc", "compare", "objects", "operands", "memcpy")
)
OID, CLOID = 0x2525200, 0x2544380
NEW = {OID: "Cancel compact JSON collect_seq", CLOID: "CancelByCloid compact JSON collect_seq"}
KEYS = {OID: {0x5f14ad: "a", 0x5f14b3: "o"}, CLOID: {0x5f14ae: "asset", 0x5f15fd: "cloid"}}
COMMON = {0x25a0dc0: "asset_field", 0x25bf330: "format_escaped_str_contents",
          0x231e050: "do_reserve_and_handle"}
VALUE = {OID: (0x243c060, "digits"), CLOID: (0x26310e0, "encode_hex")}
SYNTAX = 0x5c54800


def callers(node):
    result = []
    for tag, parent, child in (("cancel", 0x25e56a0, OID), ("cloid", 0x25e1f40, CLOID)):
        prior = runpy.run_path(str(HERE.parent / f"RE-005-action-{tag}-{parent:x}/census.py"))
        route = prior["caller"](node, parent)
        body = node.body(parent)
        assert len(body) == 565 and body[268] == 0xe8 and pc(body, parent, 269) == child
        assert node.read(pc(body, parent, 186), 7) == b"cancels"
        route.update(parent=parent, child=child, call=parent+268, block=body[259:278].hex())
        result.append(route)
    return result


def bindings(node, va, rows, local=None):
    target = node.body(va)
    assert operands(target, va) == {r["offset"]: r["kind"] for r in rows}
    calls = COMMON.copy()
    value, label = VALUE[va]
    calls[value] = label
    if local:
        im, start, syms = local
        code = im.body(start)
        assert operands(code, start) == operands(target, va)
    edges = []
    for r in rows:
        k, kind, sym = r["offset"], r["kind"], r["symbol"]
        assert (r["width"], r["addend"]) == (4, -4)
        dst = pc(target, va, k)
        edge = dict(offset=k, destination=dst)
        if local:
            link = pc(code, start, k)
            edge["linked"] = link
        if kind == 2:
            key = KEYS[va][dst]
            assert key == r["const"] and node.read(dst, len(key)) == key.encode()
            if local:
                assert im.read(link, len(key)) == key.encode()
            edge["literal"] = key
        elif kind == 4:
            assert calls[dst] in sym
            if local:
                assert syms[sym] == link
        elif dst == 0x64df508:
            assert kind == 9 and sym == "memcpy" and va == OID
            memcpy(node, dst)
            if local:
                memcpy(im, link)
        else:
            assert kind == 9 and dst == 0x64e0b08 and node.relative[dst] == SYNTAX
            assert "Error6syntax" in sym
            if local:
                assert im.relative[link] == syms[sym]
            edge["pointee"] = SYNTAX
        edges.append(edge)
    dests = [edge["destination"] for edge in edges]
    for d in (*KEYS[va], value, 0x25a0dc0, 0x25bf330):
        assert dests.count(d) == 2
    assert dests.count(0x64df508) == (2 if va == OID else 0)
    assert dests.count(0x64e0b08) == 1 and 0x231e050 in dests
    return edges


def previous(node):
    # Check distinct published builds for the immediate callees. No new rows.
    checks = {}
    for va, packet, offset in (
        (0x231e050, "sort-reverse", 2354), (0x25bf330, "json-string-writers", 702),
        (0x243c060, "json-bytes-number", 643), (SYNTAX, "serde-json-helper", 19697),
    ):
        src = HERE.parent / f"RE-002-node115-{packet}-link/linked-code.bin"
        t = node.body(va)
        assert src.read_bytes()[offset:offset+len(t)] == t
        checks[hex(va)] = dict(placed=str(src.relative_to(ROOT)), offset=offset, sha256=digest(t))
    for va, packet, source, report in (
        (0x25a0dc0, "RE-010-alt-action-serializers", "bodies", "comparison"),
        (0x26310e0, "RE-008-node115-consensus-number-fields", "hex", "hex"),
    ):
        folder = HERE.parent / packet
        rows = json.loads((folder / (report+".json")).read_bytes())["records"]
        row, = [r for r in rows if r["start"] == va]
        t = node.body(va)
        assert row["end"] == va + len(t)
        off = row["source_offset"]
        raw = (folder / (source+".bin")).read_bytes()[off:off+len(t)]
        assert digest(raw) == row["source_body_sha256"]
        result = compare(raw, t, row["relocations"])
        assert result["relocation_qualified"]
        checks[hex(va)] = dict(packet=packet, sha256=digest(raw), comparison=result)
    return checks


def rebuild(node, folder):
    writer = folder / "compact"
    im = Image(writer / "rows")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    funcs = {s: (b, r) for s, b, r in objects(writer)}
    controls = {s: (b, r) for s, b, r in objects(folder / "control") if "collect_seq" in s}
    raw, records, helpers = b"", [], {}
    for va in NEW:
        t = node.body(va)
        name, = [s for s in controls if len(controls[s][0]) == len(t)]
        body, rows = funcs[name]
        bad, fields = controls[name]
        negative = compare(bad, t, fields)
        assert not negative["relocation_qualified"]
        start = syms[name]
        symbol, = im.elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        assert symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_size"] == len(t)
        assert im.unwind(start) == node.unwind(va)
        assert compare(im.body(start), t, rows)["relocation_qualified"]
        for r in rows:
            if isinstance(r["const"], bytes):
                r["const"] = r["const"].decode()
        linked = bindings(node, va, rows, (im, start, syms))
        for edge, row in zip(linked, rows, strict=True):
            dest = edge.get("pointee", edge["destination"])
            if dest not in node.frames:
                continue
            sym = row["symbol"]
            b, rels = funcs[sym]
            ref = node.body(dest)
            result = dict(symbol=sym, start=syms[sym], local_size=len(b), target_size=len(ref),
                          source_sha256=digest(b), target_sha256=digest(ref))
            if len(b) == len(ref):
                result["comparison"] = compare(b, ref, rels)
            assert helpers.setdefault(hex(dest), result) == result
        records.append(dict(start=va, end=va+len(t), symbol=name, local=start, source_offset=len(raw),
                            source_body_sha256=digest(body), target_body_sha256=digest(t),
                            frame=node.frames[va], unwind=node.unwind(va), relocations=rows,
                            comparison=compare(body, t, rows), bindings=bindings(node, va, rows),
                            linked=linked, control=dict(raw=bad.hex(), relocations=fields, comparison=negative)))
        raw += body
    prior = previous(node)
    assert helpers.keys() == prior.keys()
    return raw, dict(target_sha256=SHA, records=records, helpers=helpers, prior=prior, callers=callers(node))


def verify(node, raw, r):
    va = r["start"]
    t = node.body(va)
    assert r["end"] == va+len(t) and r["frame"] == node.frames[va] and r["frame"]["lsda"] is None
    assert r["unwind"] == node.unwind(va)
    assert r["target_body_sha256"] == digest(t) and r["source_body_sha256"] == digest(raw)
    rows = r["relocations"]
    assert bindings(node, va, rows) == r["bindings"]
    result = compare(raw, t, rows)
    assert result == r["comparison"] and result["relocation_qualified"]
    neg = r["control"]
    assert compare(bytes.fromhex(neg["raw"]), t, neg["relocations"]) == neg["comparison"]
    assert not neg["comparison"]["relocation_qualified"]
    mask = {j: k for x in rows for k in [x["offset"]] for j in range(k, k+4)}
    for j in range(len(t)):
        flipped = bytearray(t)
        flipped[j] ^= 1
        if j in mask:
            assert pc(flipped, va, mask[j]) != pc(t, va, mask[j])
        else:
            assert not compare(raw, flipped, rows)["relocation_qualified"]
    for bad in (raw[:-1], raw+b"\0"):
        try:
            compare(bad, t, rows)
        except ValueError:
            continue
        raise AssertionError("extent")
    print(hex(va), "raw", result["raw_equal_bytes"], "/", len(t), "fixed", result["non_relocation_bytes"],
          "fields", len(rows), "CFI equal, no LSDA")
    print("control fixed differences", neg["comparison"]["non_relocation_difference_offsets"])
    print(len(t), "bit flips, truncation and extension rejected")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    binary, report = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        assert args.builds[0].resolve() != args.builds[1].resolve()
        a, b = (rebuild(node, path) for path in args.builds)
        assert a == b
        raw, doc = a
        encoded = json.dumps(doc, indent=2, sort_keys=True, default=bytes.decode) + "\n"
        if args.write:
            binary.write_bytes(raw)
            report.write_text(encoded, encoding="utf-8")
        assert report.read_text(encoding="utf-8") == encoded and binary.read_bytes() == raw
    else:
        assert not args.write
    raw, doc = binary.read_bytes(), json.loads(report.read_bytes())
    assert doc["target_sha256"] == SHA and doc["callers"] == callers(node)
    assert doc["prior"] == previous(node)
    print(SHA, "RE-005 #3912")
    offset = 0
    for r, (va, size) in zip(doc["records"], [(OID, 1582), (CLOID, 1458)], strict=True):
        assert r["start"] == va and r["source_offset"] == offset
        verify(node, raw[offset:offset+size], r)
        offset += size
    assert offset == len(raw)
    for addr, info in doc["helpers"].items():
        print(addr, "local/target", info["local_size"], info["target_size"],
              "separate prior", "placed" if "placed" in doc["prior"][addr] else "relocation-qualified")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    main()
