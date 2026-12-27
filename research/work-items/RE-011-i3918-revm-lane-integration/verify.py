"""Check the #115 read table and selected complete FDEs against this integration."""
import argparse
import csv
from functools import lru_cache
from pathlib import Path
import re
import struct
import sys

from relocations import HERE, ROOT, SHA, sha
from byte_progress import compare, load_registry, loads_evidence, sections
from fde_extents import fde_extents

TABLE = 0x646E4E0
COUNT = 21
STEP = 32
# Other #3918 addresses. This is a work list, not an ownership census.
GROUPS = {
    "stores": (0x3D49270, 0x3D49A60, 0x3D48AF0),
    "corewriter": (0x38D3880, 0x38D3490, 0x38D3990, 0x38D3EB0, 0x38D47B0, 0x38D4F10,
                   0x38D5490, 0x38D5860, 0x38D5F60, 0x38D6550, 0x38D6B30, 0x38D6ED0,
                   0x38D7280, 0x38D7830, 0x38D7BA0),
    "parser": (0x38BF120, 0x38BEE80),
    "environment": (0x433DC40, 0x434BDA0, 0x38C0510),
    "builders": (0x2C71EB0, 0x5486720, 0x54897E0, 0x29A6B90, 0x5605EE0, 0x5601E50),
    "transactions": (0x176D6C0, 0x176A1F0, 0x176B400, 0x1768FE0, 0x1768680, 0x1768AA0),
    "blocks": (0x4212780, 0x4212B50, 0x4212C50, 0x4212D60, 0x4AEB2F0),
    "checkpoints": (0x38C40F0, 0x38C56F0, 0x38C3240, 0x38C51F0, 0x38C2A40),
    "opcodes": (0x43309E0, 0x43301C0, 0x4331150, 0x4338C10, 0x4339270, 0x43384A0,
                0x43380E0, 0x4338860, 0x43379D0),
    "loops": (0x433E7A0, 0x4345480, 0x1441BC0),
}


def contents(image, sec, va, size):
    rel = va - sec["address"]
    assert 0 <= rel and rel + size <= sec["size"]
    offset = sec["offset"] + rel
    part = image[offset:offset + size]
    assert len(part) == size
    return part


def validate(data, dynamic, order, fdes):
    assert len(order) == COUNT and set(order) == set(range(0x800, 0x815))
    assert set(dynamic) == {TABLE + STEP * i + 24 for i in range(COUNT)}
    result = {}
    for n, key in enumerate(order):
        k = n * STEP
        assert data[k:k + 20] == key.to_bytes(20, "big")
        assert data[k + 20:k + 24] == bytes(4)
        info, callback = dynamic[TABLE + k + 24]
        assert info == 8 and callback in fdes and fdes[callback]["section"] == ".text"
        result[key] = callback
    assert len(set(result.values())) == COUNT
    return result


def rejected(fn, *args):
    try:
        fn(*args)
    except (AssertionError, ValueError):
        return
    raise AssertionError("mutation was accepted")


def callbacks(image, secs, fdes):
    rust = (ROOT / "src/evm/src/precompiles.rs").read_text()
    suffixes = rust.split("pub const READ_PRECOMPILE_SUFFIXES:", 1)[1].split("= [", 1)[1].split("];", 1)[0]
    order = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", suffixes)]
    size = COUNT * STEP
    table = contents(image, secs[".data.rel.ro"], TABLE, size)
    dyn = secs[".rela.dyn"]
    rel = contents(image, dyn, dyn["address"], dyn["size"])
    slots = {}
    for va, info, address in struct.iter_unpack("<QQq", rel):
        if TABLE <= va < TABLE + size:
            assert va not in slots
            slots[va] = (info, address)
    found = validate(table, slots, order, fdes)
    for index, key in enumerate(order):
        va = TABLE + STEP * index + 24
        bad = bytearray(table)
        bad[index * STEP + 19] ^= 1
        rejected(validate, bad, slots, order, fdes)
        rejected(validate, table, {**slots, va: (1, found[key])}, order, fdes)
        rejected(validate, table, {**slots, va: (8, found[key] + 1)}, order, fdes)
    print("21 ordered keys and RELATIVE slots, 63 mutations rejected")
    return found


def audit(image, sec, fdes, registry, starts):
    windows = {}
    for w in registry["windows"]:
        va = w["start"]
        if w["target"] == "node115" and va in starts:
            assert va not in windows
            windows[va] = w

    @lru_cache(maxsize=12)
    def read(name):
        path = (ROOT / name).resolve()
        assert path.is_relative_to(ROOT)
        data = path.read_bytes()
        assert sha(data) == registry["evidence_sha256"][name], name
        return data

    results = {}
    for va in sorted(starts):
        fde = fdes[va]
        assert fde["section"] == ".text"
        length = fde["end"] - va
        target = contents(image, sec, va, length)
        if va not in windows:
            results[va] = ("open", "-", "-", "-", "-", "-", "-", "-")
            continue
        w = windows[va]
        assert fde["end"] == w["end"], (hex(va), fde["end"], w["end"])
        assert sha(target) == w["target_body_sha256"]
        read(w["evidence"])
        src = w["source"]
        raw = read(src["path"])
        if src["encoding"] == "hex":
            raw = bytes.fromhex(raw.decode("ascii"))
        else:
            assert src["encoding"] == "binary"
        pos, size = src.get("offset", 0), src.get("length", length)
        body = raw[pos:pos + size]
        assert pos >= 0 and len(body) == size > 0 and sha(body) == src["body_sha256"]
        owner = (w["component"], w.get("dependency", "first-party"), w["id"])
        ref = w.get("relocations")
        if size != length:
            assert w["comparison_mode"] == "extent-mismatch" and ref is None
            rejected(compare, body, target, [])
            results[va] = ("extent-mismatch", size, "-", "-", "-", *owner)
            continue
        assert w.get("comparison_mode", "offset-aligned") == "offset-aligned"
        fields = []
        if ref:
            fields = loads_evidence(read(ref["path"]))
            for part in ref["pointer"]:
                fields = fields[part]
            if isinstance(fields, dict):
                fields = [fields]
        m = compare(body, target, fields)
        status = "qualified" if m["relocation_qualified"] else "unequal"
        if m["relocation_qualified"]:
            bad = bytearray(body)
            bad[0] ^= 1
            assert not compare(bytes(bad), target, fields)["relocation_qualified"]
        if fields:
            rejected(compare, body, target, fields + fields[:1])
        results[va] = (status, size, m["raw_equal_bytes"], m["equal_non_relocation_bytes"],
                       m["relocation_bytes"], *owner)
    return results


def verify(write):
    assert __debug__, "checks require Python assertions"
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    print("node115", SHA)
    secs = {s["name"]: s for s in sections(image)}
    _, ordered, _ = fde_extents(image)
    fdes = {f["start"]: f for f in ordered}
    reads = callbacks(image, secs, fdes)
    with (HERE / "used.tsv").open() as file:
        selected = list(csv.DictReader(file, delimiter="\t"))
    covered = (HERE / "excluded.tsv").read_text().splitlines()
    excluded = [line.split("\t") for line in covered]
    groups = {"reads": tuple(reads.values()), **GROUPS}
    inputs = {n for group in groups.values() for n in group}
    chosen = {int(row["start"], 16) for row in selected}
    skipped = {int(row[0], 16) for row in excluded}
    assert len(chosen) == len(selected) and not chosen & skipped
    starts = inputs | chosen | skipped
    assert all(sum(f["start"] == a for f in ordered) == 1 for a in starts)
    results = audit(image, secs[".text"], fdes, load_registry(ROOT), starts)
    for row in selected:
        va = int(row["start"], 16)
        expect = [row[name] for name in ("bytes", "raw_equal", "equal_outside_relocations",
                                         "relocation_bytes", "component", "attribution", "id")]
        assert results[va][0] == "qualified" and list(map(str, results[va][1:])) == expect
    for addr, name, why in excluded:
        r = results[int(addr, 16)]
        assert why == "covered" and r[0] == "qualified" and name == r[-1]
    print(f"{len(selected)} qualified inputs, {len(excluded)} already covered, {len(starts)} unique starts")
    lines = ["group\tkey\tstart\tend\tfde\ttarget_bytes\tstatus\tsource_bytes\traw_equal\t"
             "equal_outside_relocations\trelocation_bytes\tcomponent\tattribution\tid"]
    for group, values in groups.items():
        qualified = [a for a in values if results[a][0] == "qualified"]
        mismatch = [a for a in values if results[a][0] == "extent-mismatch"]
        total = sum(fdes[a]["end"] - a for a in values)
        print(f"{group}: {len(qualified)}/{len(values)} qualified, {len(mismatch)} unequal extents, {total} target bytes")
        for index, a in enumerate(values):
            key = f"0x{list(reads)[index]:04x}" if group == "reads" else "-"
            f = fdes[a]
            row = (group, key, hex(a), hex(f["end"]), hex(f["fde"]), f["end"] - a, *results[a])
            lines.append("\t".join(map(str, row)))
    assert all(results[va][0] != "open" for va in reads.values())
    blob = ("\n".join(lines) + "\n").encode()
    path = HERE / "comparisons.tsv"
    if write:
        path.write_bytes(blob)
    assert path.read_bytes() == blob
    print("comparisons.tsv", sha(blob))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    verify(parser.parse_args().write)
