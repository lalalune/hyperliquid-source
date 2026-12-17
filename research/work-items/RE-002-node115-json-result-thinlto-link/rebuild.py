"""Resolve the remaining Wave 2 and 3 Result cleanup references involving serde_json for #115."""
import argparse
from collections import Counter, defaultdict
import itertools
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE.parent / "RE-002-node115-json-map-value-seeds-link/rebuild.py"))
TARGET, digest, require, relocations, link, score, prepare = [M[k] for k in
    ("TARGET", "digest", "require", "relocations", "link", "score", "prepare")]
CENSUS = {
    2: ("0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
        "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf"),
    3: ("b9807f834400a7801500bced0129b341b8973e7feb388a674678b7d5e28f0f63",
        "87ea236a3630be1723a4da484667778997fee6e842c4eb7f9e405f73ffc5bbf1"),
}


def thin_inputs(base, directory, image, starts, waves):
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    inputs, objects, hashes, selected, archived, aliases = {}, {}, {}, {}, {}, {}
    extern = base / "RE-002-node115-thinlto-external-slots-link"

    def archive(path, expected):
        raw = path.read_bytes()
        require(digest(raw) == expected, "prior "+path.name)
        inputs[str(path.relative_to(base))] = expected
        return raw

    old = json.loads(archive(extern / "linked-comparison.json",
        "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51"))
    linked = archive(extern / "linked-code.bin", "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43")
    bindings = json.loads(archive(extern / "bindings.json",
        "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    known = {(k, n): d for k, n, d in bindings["bindings"]}
    require(old["target_sha256"] == TARGET, "external bindings target")
    existing = {r["start"]: r for r in old["records"]}

    for wave in waves:
        folder = base / f"RE-002-node115-thinlto-wave{wave}-census"
        record_hash, body_hash = CENSUS[wave]
        source = json.loads(archive(folder / "census.json", record_hash))
        require(source["target"]["sha256"] == TARGET, "census target")
        bodies = archive(folder / "bodies.bin", body_hash)
        lockfiles = {e["bin_name"]: e for e in source["locks"]}
        for i, original in enumerate(source["records"]):
            v = original["start"]
            if v not in starts:
                continue
            n = original["end"]-v
            require(v not in selected and n > 0, "one complete census input")
            name = original["cgu"]
            if name not in objects:
                lock = lockfiles[original["bin_name"]]
                harness = lock["bin_name"].removeprefix("thinlto_")
                group = "std-vendor" if harness.startswith("sv") else "wave"+harness[1]
                path = base / f"RE-002-node115-thinlto-{group}-census" / harness / "Cargo.lock"
                archive(path, lock["sha256"])
                raw = (directory / name).read_bytes()
                objects[name] = prior["NAME"]["Object"](raw)
                hashes[name] = digest(raw)
            obj = objects[name]
            func, = [s for s in obj.syms if s[0] == original["symbol"] and s[1] == 2 and s[2] and s[4] == n]
            raw = obj.symbol_bytes(func)
            j = original["source_offset"]
            require(raw == bodies[j:j+n] and digest(raw) == original["source_body_sha256"], "earlier compiler body")
            fields = relocations(obj, func)
            require([dict(offset=p, width=4, kind=k, addend=a) for p, k, a, name in fields] ==
                    original["relocations"], "earlier compiler fields")
            placed = {}
            row = existing[v]
            require(row["wave"] == "wave"+str(wave) and row["index"] == i and row["end"] == v+n and
                    row["target_body_sha256"] == original["target_body_sha256"] and
                    row["unlinked_sha256"] == digest(raw), "external record")
            saved = []
            for p, k, a, symbol in fields:
                if p in row["placed"]:
                    placed[p] = known[k, symbol]
                else:
                    saved.append(dict(offset=p, width=4, kind=k, addend=a))
            partial = link(v, raw, fields, [placed.get(p, v+p-a) for p, k, a, _ in fields])
            j = row["source_offset"]
            require(row["placed"] == sorted(placed) and saved == row["relocations"] and
                    partial == linked[j:j+n] and digest(partial) == row["source_body_sha256"], "prior placements")
            selected[v] = (dict(original, id=row["id"], source_symbol=func[0],
                                raw_equal_bytes=row["before"], relocations=[
                                    dict(offset=p, width=4, type=k, addend=a) for p,k,a,_ in fields]), obj, func)
            archived[v] = dict(start=v, wave=wave, index=i, object=name, sha256=digest(partial),
                               retained=placed, raw_equal_bytes=row["after"], source_offset=j)
            aliases[v] = dict(candidates=original["candidate_symbols"], count=original["identical_source_count"])
    require(len(selected) == len(starts), "complete requested inputs")
    frames, links, body, _ = prepare(base, image, prior, archive, selected)
    proof = dict(inputs=inputs, objects=hashes, prior=archived, aliases=aliases)
    return prior, frames, links, body, known, selected, proof



def select(prior, image, callers, choices):
    """Score complete unmasked bodies over independent sets of disjoint fields."""
    def histogram(costs, fixed):
        hist = Counter({fixed: 1})
        for axis in costs:
            step = Counter()
            for diff, n in Counter(axis).items():
                for score, count in hist.items():
                    step[score+diff] += count*n
            hist = step
        return hist

    def unique(costs, fixed):
        hist = histogram(costs, fixed)
        require(hist[0] == 1, "nonunique selection")
        return [axis.index(0) for axis in costs], hist

    trials, winners = {}, {}
    for v, axes in choices.items():
        row, obj, func = callers[v]
        data = obj.symbol_bytes(func)
        fields = relocations(obj, func)
        used = [i for j, k, a, n in fields for i in range(j, j+4)]
        require(len(set(used)) == len(used) and min(used) >= 0 and max(used) < len(data), "operand bounds")
        require(len(axes) == len(fields) and all(axis and len(set(axis)) == len(axis) for axis in axes),
                "candidate domains")
        target = prior["read_va"](image, v, len(data))
        baseline = link(v, data, fields, [axis[0] for axis in axes])
        fixed = sum(a != b for i, (a, b) in enumerate(zip(target, baseline, strict=True)) if i not in used)
        costs = []
        for (p, k, a, n), axis in zip(fields, axes, strict=True):
            costs.append([M["compare"](struct.pack("<i", t+a-v-p), target[p:p+4]) for t in axis])
        chosen, hist = unique(costs, fixed)
        winner = tuple(axis[i] for axis, i in zip(axes, chosen, strict=True))
        sample = [[i] if len(pool) == 1 else [i, (i+1) % len(pool)]
                  for pool, i in zip(axes, chosen, strict=True)]
        controls = {}
        for mode, expected in (("one", 1), ("none", 0), ("repeat", 2)):
            wanted = bytearray(target)
            indices = [s.copy() for s in sample]
            if mode == "none":
                wanted[next(i for i in range(len(data)) if i not in used)] ^= 1
            if mode == "repeat":
                indices[0].append(chosen[0])
            short = [[axis[i] for i in ix] for axis, ix in zip(costs, indices, strict=True)]
            candidate_slots = [[axis[i] for i in ix] for axis, ix in zip(axes, indices, strict=True)]
            brute = Counter(M["compare"](link(v, data, fields, trial), wanted)
                            for trial in itertools.product(*candidate_slots))
            count = fixed+int(mode == "none")
            require(brute == histogram(short, count) and brute[0] == expected, "Cartesian controls")
            if mode != "one":
                try:
                    unique(short, count)
                except ValueError as error:
                    require(str(error) == "nonunique selection", "selection guard")
                else:
                    raise ValueError("accepted ambiguous or absent zero")
            controls[mode] = dict(sorted(brute.items()))
        trials[v] = dict(candidates=axes, scores=costs, fixed=fixed, selected=chosen,
                         combinations=dict(sorted(hist.items())), controls=controls)
        winners[v] = [winner]
    return winners, trials

def evaluate(prior, image, frames, links, selected, choices, proof):
    winners, proof["trials"] = select(prior, image, selected, choices)
    results = score(prior, image, frames, links, selected, winners, proof)
    out = json.loads(results["linked-comparison.json"])
    for row in out["records"]:
        v = row["start"]
        source, obj, func = selected[v]
        row["dependency"] = source["dependency"]
        for key in ("selected", "candidates", "mismatch_bytes"):
            del row[key]
        original = proof["prior"][v]
        raw = obj.symbol_bytes(func)
        saved = original["retained"]
        fields = relocations(obj, func)
        old = link(v, raw, fields, [saved.get(p, v+p-a) for p, k, a, _ in fields])
        require(digest(old) == original["sha256"] and row["sha256"] == source["target_body_sha256"],
                "comparison digests")
        target = prior["read_va"](image, v, len(raw))
        require(sum(x == y for x, y in zip(target, old, strict=True)) == original["raw_equal_bytes"],
                "previous partial equality")
        for f, t, ref in zip(fields, row["bindings"], row["references"], strict=True):
            if f[0] in saved:
                require(t == saved[f[0]], "prior assignment")
                ref["method"] = "retained external"
    results["linked-comparison.json"] = (json.dumps(out, separators=(",", ":"))+"\n").encode()
    return results


STARTS = (0x1703f30, 0x1d925d0, 0x1d92e50, 0x1d937a0, 0x1d93d50, 0x1d965f0, 0x1d985a0,
          0x1d9af60, 0x1d9dd90, 0x1d9eae0, 0x1da4c00, 0x1da52c0, 0x1da9c80, 0x1daad40,
          0x1db8ef0, 0x1db8f50, 0x26a9460, 0x26add30, 0x26addd0, 0x3f1ab60, 0x3f1b530,
          0x3f1b6d0, 0x3f1b940, 0x3f1c0a0, 0x3f1c140, 0x3f1c7d0, 0x3f1e330, 0x3f1f0f0,
          0x3f27b20, 0x3f2f7e0, 0x484e310, 0x4850440, 0x4856520, 0x525bb10)


def generate(base, directory, image):
    prior, frames, links, body, known, callers, proof = thin_inputs(base, directory, image, STARTS, (2, 3))

    # Evaluate helper templates without consulting any of the measured functions.
    by_length = defaultdict(list)
    for v, r in frames.items():
        if v not in callers:
            by_length[r["end"]-v].append(v)

    def helper_role(name):
        if "TxEip" in name:
            return "transaction"
        if "std..io..error..Error" in name:
            return "io"
        return name.split("17h")[0].split("drop_in_place$LT$")[-1]

    pools = defaultdict(set)
    helpers = {}
    layouts = {}
    literals = {}
    for v, (row, obj, func) in callers.items():
        require("serde_json" in func[0] and "drop_in_place$LT$core..result..Result" in func[0] and
                row["dependency"] == "rust-core", "scope")
        for p, k, a, ref in obj.rels(func[2]):
            if p in proof["prior"][v]["retained"]:
                continue
            if k == 2:
                raw = obj.section(ref[2])
                if raw == bytes(28):
                    fields = []
                    for off, kind, addend, dest in obj.rels(ref[2]):
                        require(kind == 2 and func[2] == dest[2] and off == 4*len(fields), "jump geometry")
                        fields.append((off, addend))
                    require(len(fields) == 7, "jump count")
                    layouts[v] = dict(section=ref[2], fields=fields)
                else:
                    literals[len(raw)] = (obj, ref[2], raw)
                continue
            if k == 4 and ref[1] == 3:
                ref, = [s for s in obj.syms if s[1] == 2 and s[2] == ref[2] and s[4]]
            require(k == 4 and ref[1] == 2 and ref[4] > 0, "cleanup field "+hex(v)+" "+repr(ref))
            name, _, sec, _, n = ref
            key = row["cgu"]+":"+str(sec)
            if key in helpers:
                continue
            template = obj.symbol_bytes(ref)
            fields = relocations(obj, ref)
            hits = []
            for other in by_length[n]:
                block = bytearray(body(other))
                for off, kind, addend, label in fields:
                    require(template[off:off+4] == bytes(4) and kind in (2, 4, 9), "helper field")
                    block[off:off+4] = bytes(4)
                if block == template:
                    hits.append(other)
            role = helper_role(name)
            pools[role].update(hits)
            helpers[key] = dict(source_symbol=name, role=role, bytes=n, fields=fields,
                                source_sha256=digest(template), starts=sorted(hits))

    # Alternate cleanup layouts use two allocator calls. A recursive form also
    # calls an overflow guard and an unwind path. These are candidate filters.
    free = known[9, "_rjem_sdallocx"]
    panic, = [q for (k, name), q in known.items() if k == 9 and name.endswith("panic_const_add_overflow")]
    unwind = known[4, "_Unwind_Resume"]
    alternatives = {}
    for length, others in by_length.items():
        if not 128 <= length < 1024:
            continue
        for t in others:
            block = body(t)
            small = length < 256 and block.endswith(b"\xff\xe0")
            if not small and (length < 256 or b"\xff\x15" not in block or b"\xe8" not in block):
                continue
            if block.count(b"\xff\x15") + block.count(b"\xff\x25") < 2:
                continue
            counts = defaultdict(int)
            for op in prior["MD"].disasm(block, t):
                if op.mnemonic not in ("call", "jmp"):
                    continue
                if op.size == 6 and op.bytes[:2] in (b"\xff\x15", b"\xff\x25"):
                    counts[op.address+op.size+op.disp] += 1
                if op.size == 5 and op.bytes[0] == 0xe8:
                    counts[op.operands[0].imm] += 1
            if counts[free] < 2:
                continue
            if small:
                role = "transaction"
            elif counts[panic] and counts[unwind] and any(q in frames and q not in callers and
                                                         count >= 2 for q, count in counts.items()):
                role = "serde_json..value..Value$GT$"
            else:
                continue
            pools[role].add(t)
            alternatives[t] = dict(role=role, length=length, sha256=digest(block), transfers=dict(counts))

    # Rebuild three independent jump tables, using only the addresses of the
    # measured FDEs and their compiler addends.
    ro_addr = 0x430400
    ro = prior["read_va"](image, ro_addr, 0x76e640)
    candidates = defaultdict(list)
    for v, rec in layouts.items():
        candidates[v+rec["fields"][0][1]].append(v)
    for i, (delta,) in enumerate(struct.iter_unpack("<i", ro)):
        q = ro_addr+4*i
        for v in candidates.get(q+delta, ()):
            values = [v+a-p-q for p, a in layouts[v]["fields"]]
            if struct.pack("<7i", *values) == ro[4*i:4*i+28]:
                require(all(v <= q+d < frames[v]["end"] for d in values), "local destinations")
                layouts[v].setdefault("addresses", []).append(q)
                layouts[v]["linked"] = ro[4*i:4*i+28].hex()
    require(len(layouts) == 3 and all(len(r["addresses"]) == 1 for r in layouts.values()), "complete jump tables")

    _, _, text = literals[60]
    require(text == b"internal error: entered unreachable code: invalid Once state", "panic literal")
    found = []
    at = ro.find(text)
    while at >= 0:
        found.append(ro_addr+at)
        at = ro.find(text, at+1)
    obj, section, location = literals[24]
    (p, kind, a, ref), = obj.rels(section)
    size, line, column = struct.unpack("<QII", location[8:])
    path = obj.section(ref[2])[a:a+size]
    require((p, kind) == (0, 1) and path.endswith(b"/library/std/src/sys/sync/once/futex.rs"), "Once Location")
    addresses = [q for q, t in links.items() if ro_addr <= t < ro_addr+len(ro) and
                 ro[t-ro_addr:t-ro_addr+size] == path and
                 prior["read_va"](image, q+8, 16) == location[8:]]
    choices = {}
    for v, (row, obj, func) in callers.items():
        saved = proof["prior"][v]["retained"]
        axes = []
        for p, k, a, ref in obj.rels(func[2]):
            if p in saved:
                axes.append([saved[p]])
            elif k == 4:
                axes.append(sorted(pools[helper_role(M["P"]["symbol"](obj, ref))]))
            elif v in layouts:
                axes.append(layouts[v]["addresses"])
            else:
                axes.append(found if ref[2] == literals[60][1] else sorted(addresses))
        require(all(axes), "candidate pool "+hex(v))
        choices[v] = axes
    proof.update(helpers=helpers, alternatives=alternatives, jumps=layouts, literal=found,
                 path=path.decode(), locations=sorted(addresses), line=line, column=column)
    result = evaluate(prior, image, frames, links, callers, choices, proof)
    # The comparison includes deliberately inconsistent assignments. Check
    # the sole winner against stricter symbol equality as well.
    for entry in json.loads(result["linked-comparison.json"])["records"]:
        labels = {}
        for (p, k, a, label), t in zip(entry["fields"], entry["bindings"], strict=True):
            require(labels.setdefault((k, label), t) == t, "repeated source symbol")
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    projects = (("std-vendor", "sv1"), ("std-vendor", "sv2"), ("wave2", "w2b"),
                ("wave3", "w3cs"), ("wave3", "w3_revm41"), ("wave3", "w3_alloy25"))
    image = (base.parents[1] / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.objects
        if not directory:
            out = (args.build_dir or Path(tmp)).resolve()
            for group, name in projects:
                harness = base / f"RE-002-node115-thinlto-{group}-census" / name
                subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j1", "--release",
                                "--manifest-path", harness / "Cargo.toml", "--target", "x86_64-unknown-linux-gnu",
                                "--target-dir", out], check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
            directory = out / "x86_64-unknown-linux-gnu/release/deps"
        results = generate(base, directory, image)
    from byte_progress import load_registry
    path = (args.registry or base.parent / "byte-windows.json").resolve()
    output = json.loads(results["linked-comparison.json"])
    windows = load_registry(path.parents[1], path)["windows"]
    for r in output["records"]:
        row, = [w for w in windows if w["target"] == "node115" and
                r["start"] < w["end"] and w["start"] < r["end"]]
        require(all(row[k] == r[k] for k in ("id", "start", "end", "dependency")) and
                r["sha256"] == row["target_body_sha256"], "registry identity")
    print("node #115", TARGET)
    print(len(output["records"]), "FDEs,", output["raw_equal_before"], "before,", output["bytes"], "after")
    print(sum(sum(trial["combinations"].values()) for trial in output["placement_evidence"]["trials"].values()), "trials,",
          len(output["reference_groups"]), "references,",
          sum(r["wrong_binding_mismatches"] for r in output["records"]), "shifted operand differences")
    for name, blob in results.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay "+name)
        print(digest(blob), name)


if __name__ == "__main__":
    main()
