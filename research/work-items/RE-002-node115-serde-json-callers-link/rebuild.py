"""Hold out the Wave 20 JSON cohort and place references using flanking callers."""
from bisect import bisect_left, bisect_right
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE.parent / "RE-002-node115-serde-json-shared-link/rebuild.py"))
S, read, digest, require = (P[k] for k in ("S", "read", "digest", "require"))
RELEASES = HERE.parent / "RE-002-node115-serde-json-release-sites"


def verify_reader(p):
    data = (RELEASES / "comparison.json").read_bytes()
    require(digest(data) == "8d53df17a12ef7b9d4b9e7f5c1fb6c110045a4eee042feece970e244511c82b6", "source locations")
    info = json.loads(data)
    require(info["target_sha256"] == S["TARGET"], "source location target")
    site, = [r for r in info["sites"] if (r["file"], r["line"], r["column"]) == ("src/read.rs", 570, 9)]
    require(sorted(a for a, path in site["descriptors"]) == sorted(p.locations[b"read.rs", 570, 9]),
            "all reader locations")
    return digest(data)


def furnish(p, sources):
    # Do not use a held-out function as a shape or displacement witness.
    for size, group in p.by_length.items():
        p.by_length[size] = [v for v in group if v not in p.rows]
    p.got = {slot: v for slot, v in p.got.items() if v not in p.rows}
    p.got_options = {}
    options, calls = {}, set()
    for key, (obj, sym, body, refs) in sources.items():
        fields = [(j, k, a, *P["identify"](p, obj, k, s)) for j, k, a, s in refs]
        options[key] = fields
        for j, k, add, role, name, seq in fields:
            if role == "branch":
                calls.update(seq)
    labels, branches, _ = S["external_refs"](p.text, p.rows, calls)
    code = p.text.data()
    base = p.text["sh_addr"]
    starts = sorted(p.frames)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    @lru_cache(None)
    def decode(owner):
        raw = code[owner - base:p.frames[owner] - base]
        return {pc: (length, opcode) for pc, length, opcode, args in decoder.disasm_lite(raw, owner)
                if opcode in ("lea", "call", "jmp")}

    @lru_cache(None)
    def witness(pc, role):
        width = 7 if role == "address" else 5
        mnemonics = ("lea",) if role == "address" else ("call", "jmp")
        index = bisect_right(starts, pc)
        if not index:
            return None
        owner = starts[index - 1]
        if owner in p.rows or pc + width > p.frames[owner]:
            return None
        size, opcode = decode(owner).get(pc, (0, ""))
        if size != width or opcode not in mnemonics:
            return None
        if width == 7:
            raw = code[pc - base:pc - base + 3]
            if raw[:2] not in (b"\x48\x8d", b"\x4c\x8d") or raw[2] & 0xc7 != 5:
                return None
        return pc + width + struct.unpack_from("<i", code, pc + width - base - 4)[0]

    @lru_cache(None)
    def candidates(role, seq):
        table = labels if role == "address" else branches
        return sorted((site, addr) for addr in seq for site in table[addr])

    def flanking(v, role, seq):
        choices = candidates(role, tuple(seq))
        split = bisect_left(choices, (v,))
        hits = []
        for indices in (range(split - 1, -1, -1), range(split, len(choices))):
            for i in indices:
                site, addr = choices[i]
                if witness(site, role) == addr:
                    hits.append((site, addr))
                    break
        if len(hits) != 2 or hits[0][1] != hits[1][1]:
            return None
        require(hits[0][0] < v < hits[1][0], "caller order")
        return hits[0][1], [pc for pc, dest in hits]

    plans = {}
    for v, row in sorted(p.rows.items()):
        layout = options[row["source"]["body_sha256"]]
        bound, unknown = {}, []
        for j, k, a, role, name, seq in reversed(layout):
            if not seq:
                unknown.append((j, name))
                continue
            support = []
            if name.startswith("unreachable "):
                location = bound.get(j + 7)
                if not location or not location["name"].startswith("ser.rs:") or not location.get("support"):
                    unknown.append((j, "unpaired message"))
                    continue
                support = [pc - 7 for pc in location["support"]]
                values = {witness(pc, role) for pc in support}
                if len(values) != 1 or not values.issubset(seq):
                    unknown.append((j, "message pair disagrees"))
                    continue
                addr, = values
                require(all(pc in labels[addr] for pc in support), "outside pair")
            elif len(seq) == 1:
                addr, = seq
            else:
                require(role in ("branch", "address"), "multiple choices")
                pair = flanking(v, role, seq)
                if not pair:
                    unknown.append((j, "no flanking agreement"))
                    continue
                addr, support = pair
            f = dict(offset=j, kind=k, addend=a, role=role, name=name, destination=addr,
                     basis="flanking" if support else "direct")
            if support:
                f.update(support=support, choices=len(seq))
            bound[j] = f
        plans[v] = [bound[i] for i in sorted(bound)], sorted(unknown)
    return plans


class HeldText:
    """Deny the placement step all 1,278 caller bodies, including fixed bytes."""

    def __init__(self, text, rows):
        self.header = dict(text.header)
        data = bytearray(text.data())
        base = text["sh_addr"]
        for va, row in rows.items():
            data[va - base:row["end"] - base] = bytes(row["end"] - va)
        self.contents = bytes(data)
        self.stream = BytesIO(bytes(self.header["sh_offset"]) + self.contents)

    def __getitem__(self, key):
        return self.header[key]

    def data(self):
        return self.contents


def build_predictions(rows, sources, proposals):
    """Freeze every proposed field before restoring any #115 caller byte."""
    material = bytearray()
    full = {}
    for v, (fields, gaps) in proposals.items():
        raw = sources[rows[v]["source"]["body_sha256"]][2]
        body = bytearray(raw)
        for f in fields:
            j = f["offset"]
            require(f["kind"] in (2, 4, 9) and raw[j:j+4] == bytes(4), "source field")
            struct.pack_into("<i", body, j, f["destination"] + f["addend"] - v - j)
        material.extend(struct.pack("<QII", v, len(body), len(gaps)))
        material.extend(body)
        if not gaps:
            full[rows[v]["id"]] = bytes(body)
    return digest(material), full


def compare(args):
    p = S["Placement"](args.deps)
    p.rows, sources, _ = P["cohort"](p, args)
    p.locations = P["locations"](p)
    releases = verify_reader(p)
    P["reader_location"](args.cache)
    text = p.text
    p.text = HeldText(text, p.rows)
    proposals = furnish(p, sources)
    plan_hash, full = build_predictions(p.rows, sources, proposals)
    p.text = text
    inputs = dict(baseline_sha256=P["REGISTRY"], lock=P["LOCK"], census_sha256=P["WINDOWS"],
                  reader_sources=P["CRATES"], releases_sha256=releases, plan_sha256=plan_hash)
    products = P["score"](p, sources, proposals, [], inputs)
    complete = json.loads(products["linked-comparison.json"])["records"]
    partial = json.loads(products["partial-comparison.json"])
    for entry in complete:
        off, size = entry["offset"], entry["length"]
        require(full[entry["id"]] == products["linked-code.bin"][off:off+size], "unmodified complete prediction")
    accepted = {r["id"] for r in complete}
    rows = {r["id"]: r for r in p.rows.values()}
    archive = bytearray()
    records = []
    for uid, predicted in full.items():
        row = rows[uid]
        v = row["start"]
        native = read(text, v, len(predicted))
        require((predicted == native) == (uid in accepted), "whole prediction status")
        require(digest(native) == row["target_body_sha256"], "whole prediction extent")
        records.append(dict(id=uid, start=v, offset=len(archive), length=len(predicted),
                            source_sha256=row["source"]["body_sha256"],
                            predicted_sha256=digest(predicted), target_sha256=digest(native),
                            differences=[i for i, (x, y) in enumerate(zip(native, predicted)) if x != y]))
        archive.extend(predicted)
    require(len(full) == 42 and len(accepted) == 36 and len(partial["rejected"]) == 15, "outcomes")
    products["predictions.bin"] = bytes(archive)
    report = dict(target_sha256=S["TARGET"], plan_sha256=plan_hash,
                  predictions_sha256=digest(archive), records=records)
    products["predictions.json"] = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    print("Plan", plan_hash, len(full), "complete predictions")
    print(len(complete), "whole", len(products["linked-code.bin"]), "bytes")
    print(len(partial["records"]), "partial", len(partial["untouched"]), "untouched")
    print(partial["all_fields"], "rejected", len(partial["rejected"]))
    print(partial["all_placed_roles"])
    return products


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--census", type=Path, default=P["CENSUS"])
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cargo/registry/cache")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
        print(digest(data), name)
