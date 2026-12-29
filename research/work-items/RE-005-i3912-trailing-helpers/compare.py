"""RE-005 #3912. Predict and verify all compiler fields for the trailingStop helpers."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from witnesses import (c, HERE, PRIOR, NODE, SHA, START, SPECS, ROLES, Withheld,
                       LITERALS, LOCATIONS, GOT, TABLES, predict, exception_frame, exception_program)
from extract import build, symbolic_role, PATTERNS

COMPARE = c.arms.compare
PREVIOUS_OBJECTS = {"variant", "tagged"}
FILES = ("comparison.json", "object.bin", "local.bin", "placed.bin")


def place(role, raw, rows, plan):
    """Use only real compiler field locations and the precomputed witness destinations."""
    start, size, count = SPECS[role]
    if len(raw) != size or len(rows) != count or len(plan) != count:
        raise ValueError("wrong extent or count")
    if c.references(c.decode(raw)) != [r["offset"] for r in rows]:
        raise ValueError("decode disagrees with RELA")
    data = bytearray(raw)
    end = 0
    for r, p in zip(rows, plan, strict=True):
        k, name = r["offset"], p["role"]
        kind = 9 if name in GOT | TABLES | {"memcpy"} else (
            2 if name in LITERALS or name in LOCATIONS else 4)
        if (k < end or r["kind"] != kind or r["width"] != 4 or r["addend"] != -4
                or raw[k:k+4] != bytes(4) or p["offset"] != k
                or (kind != 2 and symbolic_role(r["symbol"]) != name)):
            raise ValueError("invalid relocation")
        struct.pack_into("<i", data, k, p["destination"] + r["addend"] - (start + k))
        end = k + 4
    return bytes(data)


def prepare(sources, destinations):
    objects, local, placed = bytearray(), bytearray(), bytearray()
    records = []
    for role, (va, size, _) in SPECS.items():
        src, raw, linked = sources[role]
        plan = []
        for row, ref in zip(src["relocations"], src["local_references"], strict=True):
            name = ref["role"]
            plan.append(dict(offset=row["offset"], role=name, destination=destinations[name]))
        body = place(role, raw, src["relocations"], plan)
        records.append(dict(**src, role=role, start=va, end=va+size, offset=len(objects),
                            object_sha256=c.digest(raw), linked_sha256=c.digest(linked),
                            source_body_sha256=c.digest(body), placements=plan))
        objects.extend(raw)
        local.extend(linked)
        placed.extend(body)
    return records, bytes(objects), bytes(local), bytes(placed)


def previous(parent, role, target):
    old = parent["helpers"][ROLES[role]]
    assert old["target"] == hex(SPECS[role][0]) and old["target_sha256"] == c.digest(target)
    return dict(length=old["compiled_length"], object_sha256=old["object_sha256"],
                non_relocation_differences=old.get("comparison", {}).get(
                    "non_relocation_difference_offsets"))


def registration(record, raw):
    prior = record["prior_candidate"]
    assert prior["start"] == record["start"] and prior["end"] == record["end"]
    assert prior["dependency"] == "vendored-crates"
    assert prior["target_body_sha256"] == record["source_body_sha256"]
    src = prior["source"]
    origin = (c.ROOT / src["path"]).read_bytes()
    if src["encoding"] == "hex":
        origin = bytes.fromhex(origin.decode())
    old = origin[src["offset"]:src["offset"] + len(raw)]
    assert raw == old and c.digest(raw) == src["body_sha256"]
    refs = prior["relocations"]
    rows = json.loads((c.ROOT / refs["path"]).read_text(encoding="utf-8"))
    for key in refs["pointer"]:
        rows = rows[key]
    assert rows == [{k: row[k] for k in ("kind", "offset", "width", "addend")}
                    for row in record["relocations"]]


def associate(records):
    """Retain approved source and ownership metadata without touching any registry."""
    windows = json.loads((c.ROOT / "research/byte-windows/fp-action-wire.json").read_text(encoding="utf-8"))["windows"]
    for r in records:
        if r["role"] in PREVIOUS_OBJECTS:
            w, = [w for w in windows if w["start"] == r["start"]]
            r["prior_candidate"] = w.get("prior_candidate", w)


def check(records, objects, local, placed, destinations, *, generate=False):
    # All source bytes, destinations and placements are ready before any
    # measured target function is read. Check all 61 writer fields as well.
    node = c.Image(NODE, SHA)
    parent, = json.loads((PRIOR / "comparison.json").read_text(encoding="utf-8"))["records"]
    writer = (PRIOR / "placed.bin").read_bytes()
    assert writer == node.body(START) and len(parent["placements"]) == 61
    raw_writer = (PRIOR / "object.bin").read_bytes()
    assert c.digest(raw_writer) == parent["source_body_sha256"]
    assert COMPARE(raw_writer, writer, parent["relocations"]) == parent["comparison"]
    assert [r["offset"] for r in parent["relocations"]] == c.references(c.decode(writer))
    assert [r["offset"] for r in parent["placements"]] == c.references(c.decode(writer))
    used = Counter()
    inverse = {v: k for k, v in ROLES.items()}
    for p in parent["placements"]:
        dst = c.pc(writer, START, p["offset"])
        assert dst == p["destination"]
        if p["role"] in inverse:
            key = inverse[p["role"]]
            assert dst == destinations[key]
            used[key] += 1
    assert set(used) == set(ROLES)
    assert [r["role"] for r in records] == list(SPECS)
    cursor, counts, seen = 0, Counter(), set(used)
    for r in records:
        role = r["role"]
        va, n, count = SPECS[role]
        assert (r["start"], r["end"], r["offset"]) == (va, va+n, cursor)
        raw, linked, body = [blob[cursor:cursor+n] for blob in (objects, local, placed)]
        target = node.body(va)
        assert len(target) == n and body == target
        assert [c.digest(x) for x in (raw, linked, body)] == [
            r["object_sha256"], r["linked_sha256"], r["source_body_sha256"]]
        rows, plan = r["relocations"], r["placements"]
        assert body == place(role, raw, rows, plan)
        assert PATTERNS[role] in r["symbol"]
        assert r["source_frame"]["start"] == r["source_start"] == min(r["aliases"])
        assert r["source_frame"]["end"] == r["source_start"] + n
        assert (r["source_frame"]["lsda"] is None) == (node.frames[va]["lsda"] is None)
        unwind = node.unwind(va) if node.frames[va]["lsda"] is None else None
        fields = [row["offset"] for row in rows]
        assert c.references(c.decode(linked)) == fields == c.references(c.decode(target))
        for p, ref in zip(plan, r["local_references"], strict=True):
            k = p["offset"]
            assert c.pc(linked, r["source_start"], k) == ref["linked_destination"]
            name = p["role"]
            assert ref["role"] == name and p["destination"] == destinations[name]
            assert c.pc(target, va, k) == p["destination"]
            if name in LITERALS:
                assert bytes.fromhex(ref["data_hex"]) == LITERALS[name]
            if name in LOCATIONS:
                assert (ref["line"], ref["column"]) == LOCATIONS[name][2:]
            seen.add(name)
        if role in PREVIOUS_OBJECTS:
            registration(r, raw)
        branches = [i for i in c.decode(body) if i.mnemonic.startswith("j")]
        starts = {i.address for i in c.decode(body)}
        assert all(int(i.op_str, 16) in starts for i in branches)
        exception = exception_frame(node, va) if role == "syntax" else None
        if exception:
            assert exception_program(exception) == exception_program(r["source_exception"])
        else:
            assert r["source_unwind"] == unwind and r["source_exception"] is None
        info = dict(target_exception=exception, target_body_sha256=c.digest(target), target_frame=node.frames[va],
                    target_unwind=unwind, unwind_program_equal=True,
                    instructions=len(starts), internal_branches=len(branches),
                    parent_links=used[role], comparison=COMPARE(raw, target, rows),
                    linked_comparison=COMPARE(linked, target, rows),
                    placed_comparison=COMPARE(body, target, []))
        if role in ROLES:
            info["earlier_probe"] = previous(parent, role, target)
        assert info["comparison"]["relocation_qualified"]
        assert info["linked_comparison"]["relocation_qualified"]
        assert info["placed_comparison"]["raw_equal"]
        if generate:
            r.update(info)
        else:
            assert all(r[k] == v for k, v in info.items())
        counts.update(str(row["kind"]) for row in rows)
        cursor += n
    assert seen == destinations.keys()
    assert cursor == len(objects) == len(local) == len(placed)
    return dict(windows=len(records), bytes=cursor, relocations=sum(counts.values()),
                kinds=dict(counts), fixed=cursor - 4 * sum(counts.values()),
                writer_links=sum(used.values()), destinations=len(seen))


def profiles(records):
    """Follow inter-helper calls to the selected STT_FUNC or its other build instance."""
    indexed = {r["role"]: r for r in records}
    cross = []
    internal = 0
    for r in records:
        for row, ref in zip(r["relocations"], r["local_references"], strict=True):
            if ref["role"] not in indexed:
                continue
            dst = indexed[ref["role"]]
            if r["profile"] == dst["profile"]:
                assert ref["resolved"] == dst["source_start"]
                assert ref["body_sha256"] == dst["linked_sha256"]
                internal += 1
                continue
            assert r["role"] == "tagged"
            symbol = row["symbol"].removeprefix(".text.").removeprefix("unlikely.")
            assert symbol.split(".llvm.")[0] == dst["symbol"].split(".llvm.")[0]
            cross.append(dict(role=ref["role"], offset=row["offset"],
                              local_length=ref["length"], selected_length=dst["end"] - dst["start"]))
    return dict(shared_links=internal, cross_profile=cross)


def controls(records, objects, placed):
    tested = Counter()
    for r in records:
        role = r["role"]
        va, size, _ = SPECS[role]
        offset = r["offset"]
        raw = objects[offset:offset+size]
        expected = placed[offset:offset+size]
        rows, plan = r["relocations"], r["placements"]
        slots = {}
        for index, p in enumerate(plan):
            damaged = plan.copy()
            damaged[index] = dict(p, destination=p["destination"]+1)
            assert place(role, raw, rows, damaged) != expected
            tested["destination_shifts"] += 1
            try:
                place(role, raw, rows[:index] + rows[index+1:], plan)
            except ValueError:
                tested["omitted_fields"] += 1
            else:
                raise AssertionError("omitted field accepted")
            slots.update({p["offset"] + k: p for k in range(4)})
        for k in range(size):
            damaged = bytearray(expected)
            damaged[k] ^= 1
            if k in slots:
                p = slots[k]
                assert c.pc(damaged, va, p["offset"]) != p["destination"]
                tested["displacement_flips"] += 1
            else:
                assert not COMPARE(raw, damaged, rows)["relocation_qualified"]
                tested["fixed_flips"] += 1
    return dict(tested)


def candidates():
    # No helper gains fixed-byte coverage. The prior writer does, so emit
    # just its unlinked object for review and retain the losing control.
    root = PRIOR.relative_to(c.ROOT)
    original, = json.loads((PRIOR / "comparison.json").read_text(encoding="utf-8"))["records"]
    raw = (PRIOR / "object.bin").read_bytes()
    assert c.digest(raw) == original["source_body_sha256"]
    checked = COMPARE(raw, (PRIOR / "placed.bin").read_bytes(), original["relocations"])
    assert checked["relocation_qualified"] and checked["equal_non_relocation_bytes"] == 2423
    old = original["previous"]["registration"]
    file = str(root / "comparison.json")
    row = dict(old, label="Tagged pretty JSON trailingStop, compiler object with 61 ELF relocations (0x46d4190)",
               source=dict(path=str(root / "object.bin"), encoding="binary", offset=0,
                           length=len(raw), body_sha256=c.digest(raw)),
               source_kind="first-party clean-room compiler object, rustc 1.95.0 ThinLTO + LLVM 22.1.2 opt and llc",
               boundary_basis="Complete node #115 .text FDE and post-LTO STT_FUNC. The 61 fields are "
                              "verified against the object RELA table and instruction boundaries.",
               evidence=file, prior_candidate=old,
               relocations=dict(path=file, pointer=["records", 0, "relocations"]))
    for filename, windows in (("candidate-unlinked.json", [row]), ("helpers-candidate.json", [])):
        (c.ROOT / "work" / filename).write_text(
            json.dumps(dict(schema_version=1, windows=windows), indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--candidates", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("verification requires Python assertions")
    if args.write and not args.builds:
        parser.error("--write requires two independent builds")
    print(HERE.name, "node #115", SHA)
    destinations, witnesses = predict(Withheld())
    print("Withheld", len(SPECS), "ranges. Witnesses", len(witnesses["xrefs"]), "xrefs + two unique literals")
    report, *files = [HERE / x for x in FILES]
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        for profile in ("entry", "shared"):
            assert not (a / profile / "pretty_helpers").samefile(b / profile / "pretty_helpers")
        first = prepare(build(a), destinations)
        assert first == prepare(build(b), destinations)
        print("The two clean builds agree on all object, linked and placed bodies and metadata")
        records, *blobs = first
        if report.exists():
            prior_rows = json.loads(report.read_text(encoding="utf-8"))["records"]
            for r, prior in zip(records, prior_rows, strict=True):
                if r["role"] in PREVIOUS_OBJECTS:
                    assert prior["role"] == r["role"]
                    r["prior_candidate"] = prior["prior_candidate"]
        else:
            associate(records)
        summary = check(records, *blobs, destinations, generate=True)
        links = profiles(records)
        mutations = controls(records, blobs[0], blobs[2])
        result = dict(target_sha256=SHA, summary=summary, profiles=links,
                      controls=mutations, witnesses=witnesses, records=records)
        if args.write:
            report.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
            for f, data in zip(files, blobs, strict=True):
                f.write_bytes(data)
    doc = json.loads(report.read_text(encoding="utf-8"))
    cached = [f.read_bytes() for f in files]
    assert doc["target_sha256"] == SHA and doc["witnesses"] == witnesses
    if args.builds:
        # Checkout paths can change the local executable layout and Rust
        # symbol hashes. Compare the compiler bytes, field geometry, roles,
        # witnesses and full placements even across those layouts.
        assert blobs[0] == cached[0] and blobs[2] == cached[2]
        for new, saved in zip(records, doc["records"], strict=True):
            assert new["placements"] == saved["placements"]
            assert [{k: r[k] for k in ("offset", "kind", "addend", "width")}
                    for r in new["relocations"]] == [
                   {k: r[k] for k in ("offset", "kind", "addend", "width")}
                   for r in saved["relocations"]]
        assert result["summary"] == doc["summary"]
    rows = doc["records"]
    assert doc["summary"] == check(rows, *cached, destinations)
    assert doc["profiles"] == profiles(rows)
    assert doc["controls"] == controls(rows, cached[0], cached[2])
    print("Verified", doc["summary"])
    print("Rejected", doc["controls"])
    if args.candidates:
        candidates()
        print("Unlinked writer candidate only. No additional helper coverage.")


if __name__ == "__main__":
    main()
