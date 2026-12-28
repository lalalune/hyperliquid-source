"""RE-002 / #3906. Rebuild the inlined scheduler setup and its Foundation edges."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare

BP = HERE.parent / "RE-001-node115-blocking-references"
NC = HERE.parent / "RE-001-node115-nested-blocking-captures"
PREV = runpy.run_path(str(BP / "rebuild.py"))
P = PREV["P"]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "5d679afd2c58b3e7eef1c0ee9c34395eacb3a0fcd5e24c6ba46827c6213ab859"
SIZE = 1169
SLOTS = ("4poll", "8schedule", "7dealloc", "15try_read_output", "21drop_join_handle_slow",
         "17drop_abort_handle", "8shutdown")


def sha(data):
    return sha256(data).hexdigest()


def raw(im, a):
    _, end = im.exact_fde(a)
    return P["read"](im, a, end-a)


def destination(body, a, pos):
    return a + pos + 4 + struct.unpack_from("<i", body, pos)[0]


def put(body, start, p, kind, dest):
    if kind == 22:
        assert p == 31 and body[p-3:p].hex() == "4c8b3d"
        body[p-3:p] = bytes.fromhex("49c7c7")
        displacement = dest
    else:
        assert kind in (2, 4, 9)
        displacement = dest - start - p - 4
    assert body[p:p+4] == bytes(4)
    struct.pack_into("<i", body, p, displacement)


def extract(directory):
    funcs, symbols = P["sources"](directory)
    chosen = [(n, b, s) for n, b, s in funcs if "with_scheduler17h" in n and len(b.data[s]) == SIZE]
    assert len(chosen) == 15 and len({n for n, _, _ in chosen}) == 15
    code, = {b.data[s] for _, b, s in chosen}
    objects = []
    for name, b, section in chosen:
        fields, table = [], None
        for p, k, d, (n, sec, val) in b.operands(section):
            assert d == -4 and code[p:p+4] == bytes(4)
            item = dict(offset=p, kind=k, addend=d, symbol=n.partition(".llvm.")[0])
            if k == 22:
                assert p == 31 and "context7CONTEXT" in n
                item["relaxation"] = "gottpoff-ie-le"
            if p == 535:
                assert k == 2 and table is None
                obj, tab, v, _ = symbols[n] if not sec else (b, sec, val, None)
                assert v == 0 and obj.data[tab] == bytes(56)+struct.pack("<3Q", 88, 32, 48)
                table = []
                for j, (role, op) in enumerate(zip(SLOTS, obj.operands(tab), strict=True)):
                    off, kind, add, (symbol, _, _) = op
                    assert (off, kind, add) == (8*j, 1, 0)
                    assert "task3raw" + role in symbol
                    table.append(symbol.partition(".llvm.")[0])
            fields.append(item)
        assert len(fields) == 43 and len(table) == 7
        objects.append(dict(name=name, fields=fields, table=table))
    shape, = {tuple((f["offset"], f["kind"]) for f in obj["fields"]) for obj in objects}
    assert (535, 2) in shape and (1065, 4) in shape
    return code, objects


def independent(im, registry):
    # This TLS offset comes from the independent runtime builder. The drop
    # function defining the table family was already registered by RE-002.
    path = HERE.parent / "RE-002-node115-tokio-builder-link/linked-comparison.json"
    assert sha(path.read_bytes()) == "7dd28ce599f74b6fb490a9e545a42139f555c53ff3d72ffc2398327317cca689"
    builder = json.loads(path.read_bytes())
    ref, = (r for r in builder["records"] if r["start"] == 0x5cf9600)
    record, = (r for r in builder["builder_tls"] if r[:4] == ["driver-tokio-14", 136, 3344, 22])
    body = raw(im, ref["start"])
    assert sha(body) == ref["sha256"] and body[3341:3348].hex() == record[8]
    tls = struct.unpack_from("<i", body, 3344)[0]
    anchor = registry[0x5a90a60]
    assert anchor["id"] == "node115-i3929-tr-5a90a60"
    assert sha(raw(im, anchor["start"])) == anchor["target_body_sha256"]
    rel = im.relative()
    tables = sorted(s-40 for s, dest in rel.items() if dest == anchor["start"])
    assert len(tables) == 36
    methods, = {tuple(rel[t+8*i] for i in range(7)) for t in tables}
    assert all(a in im.fde_ends for a in methods)
    for t in tables:
        assert P["read"](im, t, 80) == bytes(56)+struct.pack("<3Q", 88, 32, 48)
    return dict(builder=ref["start"], tls=tls, drop_id=anchor["id"], tables=tables,
                methods=methods, method_hashes=[sha(raw(im, a)) for a in methods])


def candidates(im, code, fields):
    # Select on ordinary opcode bytes. No call destination or task pointer
    # participates in this classification.
    mask = set()
    for f in fields:
        off = f["offset"]
        mask.update(range(off - (3 if f["kind"] == 22 else 0), off+4))
    hits, rejected = {}, []
    for a, b in sorted(im.fde_ends.items()):
        if b - a != SIZE:
            continue
        data = raw(im, a)
        differences = [i for i, (x, y) in enumerate(zip(code, data, strict=True)) if x != y and i not in mask]
        if differences:
            rejected.append(dict(start=a, sha256=sha(data), unmasked=differences))
        else:
            hits[a] = data
    assert len(hits) == 36 and len(rejected) == 8
    return hits, rejected


def setups(im, registry, directory, facts):
    code, objs = extract(directory / "address")
    bad, bad_objs = extract(directory / "value")
    assert [i for i, (x, y) in enumerate(zip(code, bad, strict=True)) if x != y] == [1060]
    assert code[1059:1064].hex() == "488d7c2470" and bad[1059:1064].hex() == "488b7c2470"
    fields = objs[0]["fields"]
    shape = [(f["offset"], f["kind"]) for f in fields]
    assert shape == [(f["offset"], f["kind"]) for f in bad_objs[0]["fields"]]
    hits, rejected = candidates(im, code, fields)
    assert not hits.keys() & registry.keys()
    records, linked, failed = [], bytearray(), bytearray()
    for a, target in hits.items():
        peers = {k: v for k, v in hits.items() if k != a}
        assert len(peers) == 35
        image, alt, plan = bytearray(code), bytearray(bad), []
        for p, kind in shape:
            if kind == 22:
                prediction = facts["tls"]
            else:
                destinations = {destination(raw_peer, addr, p) for addr, raw_peer in peers.items()}
                if p == 535:
                    assert len(destinations) == 35 and destinations < set(facts["tables"])
                    prediction, = set(facts["tables"]) - destinations
                else:
                    prediction, = destinations
            put(image, a, p, kind, prediction)
            put(alt, a, p, kind, prediction)
            plan.append(prediction)
        assert image == target
        first = compare(code, target, fields)
        control = compare(alt, target, [])
        assert first["relocation_qualified"] and control["raw_difference_offsets"] == [1060]
        records.append(dict(start=a, end=a+SIZE, id=f"node115-tokio-blocking-setup-{a:x}",
                            source_offset=len(linked), source_body_sha256=sha(image),
                            target_body_sha256=sha(target), predictions=plan, original=first,
                            alternate=control, alternate_sha256=sha(alt)))
        linked.extend(image)
        failed.extend(alt)
    return dict(objects=objs, alternate_objects=bad_objs, records=records, other_extents=rejected,
                original_sha256=sha(code), counterexample_sha256=sha(bad)), code, bad, linked, failed


def checked(path, digest):
    data = path.read_bytes()
    assert sha(data) == digest
    return json.loads(data)


def callers(im, registry, long, linked):
    short = HERE.parent / "RE-002-node115-tokio-blocking-link/linked-comparison.json"
    prior = checked(short, "8ee649fc630a46f5d0b0492f9cf274466c5c044f968797148b666e74f9fab3e4")
    known = {r["start"] for r in prior["records"] if r["length"] == 510}
    assert len(known) == 14
    for a in known:
        assert len(raw(im, a)) == 510
        assert registry[a]["target_body_sha256"] == sha(raw(im, a))
        assert registry[a]["source"]["body_sha256"] == sha(raw(im, a))
    groups = {0x64375a8: known, 0x649db00: long}
    locations = set(groups) | {0x648f2e8}
    assert all(im.location(t, im.relative()) == ("base/src/u.rs", 531, 9) for t in locations)
    parents = checked(BP / "comparison.json", "19214a76c9422896847f145fb9fc9dcd8849abbc29907e395b94ca60dd14c68b")
    nested = checked(NC / "comparison.json", "7b05d3549ad2c7a61fe7764f8e270d483bcf49731f5c55d5813c81362a80cb7d")
    old = {BP: parents["records"], NC: nested["records"]}
    selected = {r["start"]: (group, i) for group in old for i, r in enumerate(old[group])}
    assert len(selected) == 27
    survey = parents["records"] + parents["survey"]
    assert len({r["start"] for r in survey}) == len(survey) == 51
    edges = {}
    for r in survey:
        a = r["start"]
        data = raw(im, a)
        assert a + len(data) == r["end"]
        ops = list(PREV["refs"](data, a))
        loads = [(pc, t) for pc, k, t in ops if k == 2 and t in locations]
        site, = {t for _, t in loads}
        calls = [(p, d) for pc, _ in loads for p, k, d in ops if k == 4 and pc < p < pc+45]
        if site not in groups:
            assert a == 0x452aab0 and len(loads) == 1 and not calls
            continue
        (pc, dest), = calls
        assert data[pc-a] == 0xe8 and len(loads) == 2
        edges[a] = dict(start=a, site=site, loads=[p for p, _ in loads], call=pc, observed=dest)
    assert len(edges) == 50 and selected.keys() <= edges.keys()
    records, saved = [], []
    for a, edge in sorted(edges.items()):
        cohort = groups[edge["site"]]
        others = [e["observed"] for x, e in edges.items() if x != a and e["site"] == edge["site"]]
        assert len(others) == len(set(others)) == len(cohort)-1 and set(others) < cohort
        guess, = cohort - set(others)
        edge["prediction"] = guess
        assert guess == edge["observed"]
        if a not in selected:
            continue
        group, i = selected[a]
        row = old[group][i]
        w = registry[a]
        assert w["id"] == row["id"] and "dependency" not in w
        assert w["source"]["path"] == str((group / "placed.bin").relative_to(ROOT))
        assert w["relocations"] == dict(path=str((group / "comparison.json").relative_to(ROOT)),
                                        pointer=["records", i, "relocations"])
        target = raw(im, a)
        assert sha(target) == w["target_body_sha256"] == row["target_body_sha256"]
        offset = w["source"]["offset"]
        code = bytearray((group / "placed.bin").read_bytes()[offset:offset+len(target)])
        assert sha(code) == w["source"]["body_sha256"] == row["source_body_sha256"]
        f = edge["call"]+1-a
        masks = row["relocations"]
        remaining = [m for m in masks if m["offset"] != f]
        assert len(masks) == 3 and dict(offset=f, kind=4, addend=-4) in masks
        work = [p if group == BP else p["mask"] for p in row["plan"] if p["role"] == "work"]
        assert remaining == [dict(offset=m["offset"], kind=m["kind"], addend=-4) for m in work]
        assert code[f-1] == 0xe8 and len(remaining) == 2
        before = compare(code, target, masks)
        put(code, a, f, 4, guess)
        after = compare(code, target, remaining)
        assert before["relocation_qualified"] and after["relocation_qualified"] and not after["raw_equal"]
        records.append(dict(start=a, end=a+len(target), id=w["id"], prior_index=len(saved),
                            source_offset=len(linked), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), original=before, comparison=after,
                            offset=f, prediction=guess, relocations=remaining))
        linked.extend(code)
        saved.append(w)
    return records, saved, list(edges.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    db = checked(args.baseline, BASE)
    assert db["targets"]["node115"]["sha256"] == TARGET
    reg = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
    im = load_image()
    facts = independent(im, reg)
    doc, code, bad, linked, failed = setups(im, reg, args.build, facts)
    setups_only = doc["records"]
    changes, saved, edges = callers(im, reg, {r["start"] for r in setups_only}, linked)
    counts = dict(setups=len(setups_only), setup_bytes=len(failed), fields=len(setups_only)*43,
                  initial_raw=sum(r["original"]["raw_equal_bytes"] for r in setups_only),
                  callers=len(changes), caller_bytes=len(linked)-len(failed), surveyed=len(edges),
                  caller_before=sum(r["original"]["raw_equal_bytes"] for r in changes),
                  caller_after=sum(r["comparison"]["raw_equal_bytes"] for r in changes),
                  pending=sum(len(r["relocations"]) for r in changes))
    doc.update(target_sha256=TARGET, base_sha256=BASE, facts=facts, calls=edges,
               counts=counts, records=setups_only+changes, placed_sha256=sha(linked))
    args.out.mkdir(parents=True, exist_ok=False)
    for name, data in (("comparison.json", doc), ("previous.json", saved)):
        (args.out / name).write_text(json.dumps(data, sort_keys=True, separators=(",", ":"))+"\n", encoding="utf-8")
    for name, blob in (("original", code), ("alternate", bad), ("placed", linked), ("rejected", failed)):
        (args.out / (name+".bin")).write_bytes(blob)
    print("node115", TARGET)
    print("counts", counts)
    print("placed", sha(linked))


if __name__ == "__main__":
    main()
