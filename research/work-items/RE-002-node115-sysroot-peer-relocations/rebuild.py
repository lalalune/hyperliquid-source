"""Place Rust sysroot census relocation fields from disjoint node #115 FDEs."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from abci_preflight_result115 import read_va
from elf_index import sections
from fde_extents import fde_extents

ORIGINAL = HERE.parent / "RE-002-node115-sysroot-residual-census"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "f675fbcda6cbadb1e9be5dd024e6d79175cb7189e8df359bb9d87f93352e8165"
CENSUS = "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf"
CUTS = (0x2E00000, 0x4700000)


def digest(data):
    return sha256(data).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, f"changed {path.name}")
    return data


def region(va):
    return sum(va >= cut for cut in CUTS)


def templates(rows, blob):
    """Inputs are unlinked compiler sections, never the measured instructions."""
    groups = defaultdict(list)
    raw = {}
    for a, row in rows.items():
        off, n = row["source_offset"], row["end"] - a
        body = blob[off:off+n]
        require(len(body) == n and digest(body) == row["source_body_sha256"], "compiler body")
        if row["raw_equal"] or row["tls"]:
            continue
        require(row["positive_references"] and "code-callee-differs" not in row["link_outcomes"]
                and not any("MISMATCH" in key for key in row["link_outcomes"]), "input link")
        fields = []
        end = 0
        for f in row["relocations"]:
            pos, kind = f["offset"], f["kind"]
            require(f["width"] == 4 and kind in (2, 4, 9) and end <= pos
                    and body[pos:pos+4] == bytes(4), "unexpected compiler relocation")
            fields.append((pos, kind, f["addend"]))
            end = pos + 4
        require(fields, "missing relocations")
        groups[body, tuple(fields)].append(a)
        raw[a] = body
    return groups, raw


def partition(groups, eligible):
    """Reserve peers by address alone. Each group has at least one witness."""
    peers = {}
    for members in groups.values():
        seeds = set(members) - eligible
        live = sorted(set(members) & eligible)
        if not live:
            continue
        for band in range(len(CUTS) + 1):
            same = [a for a in live if region(a) == band]
            if len(same) > 1 and not any(region(b) == band for b in seeds):
                seeds.add(same[0])
        if not seeds:
            seeds.add(live[0])
        for a in live:
            if a not in seeds:
                peers[a] = min(seeds, key=lambda b: (region(a) != region(b), abs(a-b), b))
    require(peers and not peers.keys() & set(peers.values()), "overlapping partitions")
    return peers


def decode_witness(a, body, source, fields):
    """Decode S = disp32 + P - A in a held-out complete FDE only."""
    clean = bytearray(body)
    dests = []
    for f in fields:
        pos = f["offset"]
        disp, = struct.unpack_from("<i", body, pos)
        dests.append(disp + a + pos - f["addend"])
        clean[pos:pos+4] = bytes(4)
    require(clean == source, "witness differs outside compiler fields")
    return tuple(dests)


def proposals(groups, peers, rows, witness):
    """No artifact access here. Every observation must come from outside peers.keys()."""
    require(not witness.keys() & peers.keys(), "caller bytes used to predict addresses")
    table = defaultdict(lambda: defaultdict(list))
    for (_, fields), members in groups.items():
        for left, right in permutations(sorted(witness.keys() & set(members)), 2):
            if region(left) == region(right):
                continue
            for (pos, kind, _), x, y in zip(fields, witness[left], witness[right], strict=True):
                key = (region(left), region(right), kind, x)
                table[key][y].append((left, right, pos))

    plans = {}
    for a, b in sorted(peers.items()):
        plan = []
        for f, x in zip(rows[a]["relocations"], witness[b], strict=True):
            key = (region(b), region(a), f["kind"], x)
            seen = table.get(key, {})
            if len(seen) == 1:
                dest = next(iter(seen))
            else:
                dest = a if x == b else x
            plan.append(dest)
        plans[a] = tuple(plan)
    return plans, [[list(k), [[v, sorted(examples)] for v, examples in sorted(values.items())]]
                   for k, values in sorted(table.items())]


def place(source, a, fields, dests):
    result = bytearray(source)
    for f, dest in zip(fields, dests, strict=True):
        if dest is not None:
            pos = f["offset"]
            struct.pack_into("<i", result, pos, dest + f["addend"] - (a + pos))
    return bytes(result)


def differing(x, y):
    return [i for i, (u, v) in enumerate(zip(x, y, strict=True)) if u != v]


def compare(rows, raw, peers, witness, plans, captured, registry, frames):
    """Compare the frozen proposals once. Never substitute a second destination."""
    stats = Counter()
    totals = defaultdict(Counter)
    code, rejected = bytearray(), bytearray()
    previous, records = [], []
    for a, dests in sorted(plans.items()):
        w, row, src, b = registry[a], rows[a], raw[a], peers[a]
        fields = row["relocations"]
        trial = place(src, a, fields, dests)
        target = captured(a)
        raw_diff = differing(src, target)
        failed = differing(trial, target)
        initial = [a if x == b else x for x in witness[b]]
        baseline = place(src, a, fields, initial)
        stats["peer_only_full"] += baseline == target
        stats["peer_only_bytes"] += len(src) if baseline == target else 0
        stats["cross_region"] += region(a) != region(b)
        stats["trial_bytes"] += len(src)
        stats["trial_equal"] += len(src) - len(failed)
        trial_offset = None
        if failed:
            trial_offset = len(rejected)
            rejected.extend(trial)
        accepted, remaining = [], []
        for f, dest, first in zip(fields, dests, initial, strict=True):
            p = f["offset"]
            count = totals[f["kind"]]
            count["proposed"] += 1
            count["translated"] += first != dest
            if trial[p:p+4] == target[p:p+4]:
                accepted.append(dest)
                count["accepted"] += 1
                count["accepted_translated"] += first != dest
            else:
                remaining.append(f)
                accepted.append(None)
        placed = place(src, a, fields, accepted)
        diff = differing(placed, target)
        mask = {i for f in remaining for i in range(f["offset"], f["offset"]+4)}
        require(set(diff) <= mask and bool(diff) == bool(remaining), "unexpected differences")
        shifted = place(src, a, fields, [None if d is None else d+8 for d in accepted])
        for f, dest in zip(fields, accepted, strict=True):
            p = f["offset"]
            if dest is not None:
                require(shifted[p:p+4] != target[p:p+4], "negative control survived")
                stats["shifted_fields"] += 1
        stats["shifted_changed_bytes"] += len(differing(placed, shifted))
        stats["before_equal"] += len(src) - len(raw_diff)
        stats["after_equal"] += len(src) - len(diff)
        stats["full"] += not diff
        stats["full_bytes"] += 0 if diff else len(src)
        stats["remaining_fields"] += len(remaining)
        stats["remaining_differences"] += len(diff)
        prior = None
        if len(diff) < len(raw_diff):
            prior = len(previous)
            previous.append(w)
        records.append(dict(id=w["id"], start=a, end=row["end"], fde=frames[a]["fde"],
                            peer=b, prior_index=prior, target_body_sha256=row["target_body_sha256"],
                            unlinked_sha256=digest(src), source_offset=len(code), source_body_sha256=digest(placed),
                            before_raw_equal_bytes=len(src)-len(raw_diff), raw_equal_bytes=len(src)-len(diff),
                            destinations=dests, rejected_offset=trial_offset, trial_sha256=digest(trial),
                            trial_difference_offsets=failed, raw_difference_offsets=diff, relocations=remaining))
        code.extend(placed)
    stats.update(attempted=len(records), registered=len(previous), rejected=len(records)-stats["full"])
    return stats, dict(sorted(totals.items())), records, previous, bytes(code), bytes(rejected)


def lines(rows):
    return (",\n".join(json.dumps(r, separators=(",", ":"), sort_keys=True) for r in rows)).encode()


def rebuild(base):
    census = json.loads(pinned(ORIGINAL / "census.json", CENSUS))
    blob = pinned(ORIGINAL / "bodies.bin", census["bodies"]["sha256"])
    require(census["target"]["sha256"] == NODE, "wrong node")
    registry = {r["start"]: r for r in json.loads(pinned(base, BASE))["windows"] if r["target"] == "node115"}
    node = pinned(ROOT / "artifacts/node/115/hl-node", NODE)
    secs = sections(node)
    frames = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    rows = {r["start"]: r for r in census["records"]}
    require(len(rows) == len(census["records"]) == 3221, "census extent")
    eligible = set()
    for index, (a, row) in enumerate(rows.items()):
        w = registry[a]
        require(frames[a]["end"] == row["end"] == w["end"], "boundary")
        require(w["target_body_sha256"] == row["target_body_sha256"], "target digest")
        if w["source"]["path"] == str(ORIGINAL.relative_to(ROOT) / "bodies.bin"):
            require(w["component"] == "foundation" and row["dependency"] == w["dependency"]
                    and w["source"]["body_sha256"] == row["source_body_sha256"]
                    and w["source"]["offset"] == row["source_offset"]
                    and w["relocations"]["pointer"] == ["records", index, "relocations"]
                    and w["relocations"]["path"] == str(ORIGINAL.relative_to(ROOT) / "census.json"),
                    "census provenance")
            eligible.add(a)
    groups, raw = templates(rows, blob)
    peers = partition(groups, eligible)

    def captured(a):
        body = read_va(node, secs, a, rows[a]["end"] - a, True)
        require(digest(body) == rows[a]["target_body_sha256"], "frame bytes")
        return body

    witnesses = {a: decode_witness(a, captured(a), body, rows[a]["relocations"])
                 for a, body in sorted(raw.items()) if a not in peers}
    plans, translations = proposals(groups, peers, rows, witnesses)
    require(plans.keys() == peers.keys(), "incomplete plan")
    print(len(groups), "compiler templates,", len(witnesses), "outside functions,",
          len(set(peers.values())), "direct peers,", len(translations), "region lookups")
    print(len(plans), "plans frozen before reading any measured body")
    stats, counts, records, previous, placed, rejected = compare(
        rows, raw, peers, witnesses, plans, captured, registry, frames)
    print(json.dumps(stats, sort_keys=True))
    print(json.dumps(counts, sort_keys=True))
    witness_rows = [[a, frames[a]["fde"], rows[a]["target_body_sha256"], refs]
                    for a, refs in witnesses.items()]
    report = dict(target_sha256=NODE, input_registry_sha256=BASE, census_sha256=CENSUS,
                  unlinked_sha256=digest(blob), placed_sha256=digest(placed), rejected_sha256=digest(rejected),
                  region_cuts=CUTS, stats=stats, counts=counts)
    header = json.dumps(report, indent=2, sort_keys=True)[:-2].encode()
    return {"placed.bin": placed, "rejected.bin": rejected,
            "previous.json": b"[\n" + lines(previous) + b"\n]\n",
            "comparison.json": header + b',\n  "witnesses": [\n' + lines(witness_rows)
            + b'\n  ],\n  "translations": [\n' + lines(translations)
            + b'\n  ],\n  "records": [\n' + lines(records) + b'\n  ]\n}\n'}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in rebuild(args.registry).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "replay differs at " + name)
        print(digest(data), name)
