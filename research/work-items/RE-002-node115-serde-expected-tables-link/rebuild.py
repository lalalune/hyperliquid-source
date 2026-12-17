"""Enumerate formatting tables independently of the measured node #115 visitors."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
PRIOR = ITEMS / "RE-002-node115-serde-visitor-segments"
OTHER = ITEMS / "RE-002-node115-serde-visitor-ancestor-link"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def require(check, detail):
    if not check:
        raise ValueError(detail)


def encode(data):
    return (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode()


def pool(image, text, ro, relro, relocs, ends, excluded, resolve):
    # Withhold all 2,910 methods, including previously resolved ones. In
    # particular the search for formatter literals may follow a call.
    data = bytearray(image)
    delta = text["offset"] - text["address"]
    for a in excluded:
        data[a+delta:ends[a]+delta] = bytes(ends[a] - a)
    start = relro["address"]
    candidates = []
    for slot in sorted(relocs):
        addr = slot - 24
        if addr % 8 or not start <= addr <= start + relro["size"] - 32:
            continue
        if any(addr + off in relocs for off in (0, 8, 16)):
            continue
        pos = addr + relro["offset"] - start
        if struct.unpack_from("<QQQ", data, pos) != (0, 0, 1):
            continue
        table = resolve(data, text, ro, relro, relocs, ends, addr)
        if table:
            require(table["fmt_va"] == relocs[slot] and table["fmt_va"] not in excluded, "formatter")
            candidates.append(table)
    require(len(candidates) == 8259, "Expected-shaped table population")
    return candidates


def choose(source, off, a, tables, target_digest):
    # Hash complete trial bodies, never read a native operand to build a candidate.
    # The ordered digest includes every failure, in ascending table-address order.
    all_hashes = sha256()
    winners = []
    trial = bytearray(source)
    require(trial[off:off+4] == bytes(4), "unplaced PC32")
    for table in tables:
        struct.pack_into("<i", trial, off, table - a - off - 4)
        h = sha256(trial).digest()
        all_hashes.update(h)
        if h == target_digest:
            winners.append((table, bytes(trial)))
    require(len(winners) == 1, f"finite table search at {a:#x}")
    return winners[0][0], winners[0][1], all_hashes.hexdigest()


def replay(args):
    script = PRIOR / "rebuild.py"
    require(digest(script.read_bytes()) == "8c80cb0c46f8479d395aef9a03cad917b3d4e89822f7677ec3e7649884aa49cc",
            "segment replay")
    old = runpy.run_path(str(script))
    regenerated = old["replay"](args)
    for name, data in regenerated.items():
        require(data == (PRIOR / name).read_bytes(), name)
    inputs = json.loads(regenerated["previous.json"])
    prior = json.loads(regenerated["comparison.json"])
    require(prior["target_sha256"] == TARGET and
            digest(regenerated["comparison.json"]) == "b75f827d25f339d39ecc0944908e3740fa39b5b17ea9da64e944ee3a0f4007d9",
            "partial placements")
    placed = regenerated["placed.bin"]
    ancestors = (OTHER / "linked-comparison.json").read_bytes()
    require(digest(ancestors) == "a3cdb70e14523e3215cea6e2662a105a14beb643bcf822fe497b35f2d50be9e9",
            "ancestor exclusions")
    skip = {r["id"]: r for r in json.loads(ancestors)["records"]}
    image, text, ro, relro, relocs, ends = old["S"]["BRANCH"]["inputs"]()
    require(digest(image) == TARGET, "ELF digest")
    delta = text["offset"] - text["address"]
    withheld = {r["start"] for r in prior["records"]}
    require(len(withheld) == len(inputs) == 2910 and len(skip) == 111, "cohort")
    evidence = pool(image, text, ro, relro, relocs, ends, withheld,
                    old["P"]["PRIOR"]["resolve_expected_vtable"])
    tables = [row["vtable_va"] for row in evidence]
    require(sorted(set(tables)) == tables, "canonical table order")
    print("Candidate tables", len(tables), "formatter addresses", len({x["fmt_va"] for x in evidence}),
          "distinct texts", len({x["expected"] for x in evidence}), flush=True)
    results = []
    archive = bytearray()
    counts = Counter()
    used = set()
    for i, (row, entry) in enumerate(zip(prior["records"], inputs, strict=True)):
        a, b, uid = row["start"], row["end"], row["id"]
        require((uid, a, b) == (entry["id"], entry["start"], entry["end"]) and b == ends[a], uid)
        pin = entry["target_body_sha256"]
        if not row["relocations"]:
            require(row["source_body_sha256"] == pin, "segment winner")
            counts["previous_exact"] += 1
            continue
        if uid in skip:
            earlier = skip.pop(uid)
            require(earlier["sha256"] == pin and earlier["prior_sha256"] == row["source_body_sha256"],
                    "ancestor winner")
            continue
        f, = row["relocations"]
        off = f["offset"]
        require(f == dict(offset=off, width=4, kind=2, addend=-4), "single PC32")
        pos = row["source_offset"]
        raw = placed[pos:pos+b-a]
        require(digest(raw) == row["source_body_sha256"] != pin, "previous body")
        table, linked, all_hashes = choose(raw, off, a, tables, bytes.fromhex(pin))
        native = image[a+delta:b+delta]
        require(linked == native and digest(native) == pin, "complete literal comparison")
        shifted = bytearray(raw)
        struct.pack_into("<i", shifted, off, table + 8 - a - off - 4)
        require(shifted != native, "table shifted by one slot")
        damaged = bytearray(linked)
        for j in range(len(linked)):
            damaged[j] ^= 1
            require(damaged != native, "mutation")
            damaged[j] ^= 1
        mismatch = [j for j, (x, y) in enumerate(zip(raw, native, strict=True)) if x != y]
        require(mismatch and set(mismatch) <= set(range(off, off+4)), "PC32 extent")
        results.append(dict(id=uid, start=a, end=b, offset=len(archive), length=b-a,
                            index=i, field=off, table=table, trial_digest=all_hashes, sha256=pin,
                            prior_sha256=digest(raw), differences=mismatch))
        archive.extend(linked)
        used.add(table)
        counts.update(functions=1, byte_count=b-a, mismatches_before=len(mismatch),
                      attempts=len(tables), alternatives=len(tables)-1, table_shifts=1, corruptions=b-a)
    require(not skip and counts["previous_exact"] == 23 and len(results) == 2776, "complete coverage")
    counts["tables_used"] = len(used)
    print(dict(counts))
    matrix = encode(evidence)
    report = dict(target_sha256=TARGET, summary=counts, linked_sha256=digest(archive),
                  tables_sha256=digest(matrix), records=results)
    # Preserve the active registry separately so a promotion does not inline
    # a second copy of every visitor and its prior candidate.
    raw = args.active.read_bytes()
    require(digest(raw) == "537fcc8b63b82d408a5267b03e22cb2dcc6ecc5228fb226f576cd985ef4c730a",
            "active registry")
    previous = {w["id"]: w for w in json.loads(raw)["windows"]
                if w["evidence"].endswith("/RE-002-node115-serde-visitor-segments/comparison.json")
                and w["relocations"]}
    history = []
    for item in results:
        w = previous.pop(item["id"])
        require(w["source"]["body_sha256"] == item["prior_sha256"] and
                w["target_body_sha256"] == item["sha256"] and
                (w["start"], w["end"]) == (item["start"], item["end"]) and
                w["relocations"]["pointer"] == ["records", item["index"], "relocations"] and
                w["prior_candidate"]["pointer"] == [item["index"]], "history")
        history.append(w)
    require(not previous, "active cohort")
    prior_data = encode(history)
    report["previous_sha256"] = digest(prior_data)
    return {"candidate-tables.json": matrix, "previous.json": prior_data, "linked-code.bin": archive,
            "linked-comparison.json": encode(report)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--active", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--build-dir", type=Path)
    group.add_argument("--deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in replay(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed " + name)
        print(digest(data), name)
