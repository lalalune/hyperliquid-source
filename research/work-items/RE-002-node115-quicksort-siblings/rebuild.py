"""Resolve quicksort PC-relative fields using disjoint sort siblings in Linux node #115."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-quicksort-triples-link/rebuild.py"))
S, U, C, R, digest, require = (Q[k] for k in ("S", "U", "C", "R", "digest", "require"))
BASE = "16430f0539466a1793bccf1ff1ddcddde252626ded36caa0f8898c7b782512d0"


def encode(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def common(image, rows, deps, frames, delta):
    """Use only outside FDEs. Even the later witnesses are blank at this stage."""
    read, _, fixed = S["index_node"](image)
    resolver = U["Resolver"](image, {}, read, fixed["_Unwind_Resume"])
    fixed.update(R["panic_bindings"](resolver.slots, read))
    census, templates, payloads, inputs = Q["inputs"](deps, resolver)
    require(census == rows, "compiler and census cohort")

    def body(va):
        require(va not in rows, "quicksort body in outside scan")
        return image[va + delta:frames[va] + delta]

    drift, anchors = Q["references"](rows, payloads, resolver.slots, frames, body, fixed)
    matched = Q["match_helpers"](rows, templates, fixed, frames, body)
    plans = {}
    groups = defaultdict(list)
    for va, row in sorted(rows.items()):
        name = row["source_symbol"]
        raw, fields = templates[name]
        neighbors = sorted(a for a in anchors if abs(a - va) < 65536)
        require(neighbors, "missing panic location witness")
        dest = {**fixed, name: drift[va]["slot"]}
        for pc in neighbors:
            for _, symbol, address in anchors[pc]["loads"]:
                require(dest.setdefault(symbol, address) == address, "ambiguous panic reference")
        other, = [n for _, _, _, n in fields if n.startswith(Q["DRIFT"])]
        dest[other] = drift[va]["va"]
        unknown = sorted(n for _, _, _, n in fields if n not in dest)
        require(len(unknown) == 2 and unknown[0].startswith(Q["PIVOT"])
                and unknown[1].startswith(Q["GENERAL"]), "helper pair")
        choices = tuple(tuple(sorted(a for a in matched[n]["matches"] if abs(a - va) < 2**21))
                        for n in unknown)
        if all(len(v) == 1 for v in choices):
            continue  # Previously placed at the earlier 65 singleton sites.
        plans[va] = (raw, fields, dest, neighbors, unknown, choices)
        if all(choices):
            groups[choices].append(va)
    require(len(plans) == 308 and sum(map(len, groups.values())) == 307, "unresolved population")
    report = dict(inputs=inputs, payloads=payloads, drift=drift, anchors=anchors,
                  helpers=matched, fixed_bindings=fixed)
    return plans, groups, report


def predict(groups, plans, rows, original):
    """Read every fifth caller starting at zero. No predictions can become witnesses."""
    disasm = Cs(CS_ARCH_X86, CS_MODE_64)
    predictions, evidence = {}, []
    for choices, members in groups.items():
        observed = {}
        for va in members[::5]:
            raw, fields, dest, _, keys, _ = plans[va]
            target = original(rows[va])
            instructions = {b.address: bytes(b.bytes) for b in disasm.disasm(target, va)}
            values = []
            for name, candidates in zip(keys, choices):
                (p, k, add), = [(p, k, add) for p, k, add, n in fields if n == name]
                require(k == 4 and add == -4 and target[p - 1] == 0xe8
                        and instructions[va + p - 1] == target[p - 1:p + 4], "direct sibling call")
                value = va + p + 4 + struct.unpack_from("<i", target, p)[0]
                require(value in candidates, "sibling callee choice")
                values.append(value)
            bound = {**dest, **dict(zip(keys, values))}
            require(U["place"](raw, fields, va, bound) == target, "witness body")
            observed[va] = tuple(values)
        counts = Counter(observed.values())
        for va in members:
            if va in observed:
                continue
            witness = min(observed, key=lambda w: (-counts[observed[w]], abs(w - va), w))
            predictions[va] = dict(witness=witness, pair=observed[witness])
        evidence.append(dict(choices=choices, members=members, witnesses=observed))
    require(not any(w in predictions for group in evidence for w in group["witnesses"]),
            "overlapping callers")
    return predictions, evidence

def replay(deps, baseline):
    require(digest(baseline) == BASE, "baseline registry")
    registry = {w["id"]: w for w in json.loads(baseline)["windows"]}
    earlier = [w for w in registry.values() if w["id"].startswith("node115-coll-w12-")
               and "4sort" in w["label"] and "prior_candidate" in w]
    require(len(earlier) == 909, "prior sort cohort")
    old_sort = []
    for w in sorted(earlier, key=lambda v: v["start"]):
        source = w["prior_candidate"]
        require(all(source[k] == w[k] for k in ("id", "start", "end", "target_body_sha256"))
                and w["source"]["body_sha256"] == w["target_body_sha256"], "prior sort record")
        old_sort.append(source)
    image = S["NODE"].read_bytes()
    require(digest(image) == S["TARGET"], "node #115 SHA-256")
    census = json.loads((Q["A"]["COLL"] / "census.json").read_bytes())
    rows = {w["start"]: w for w in census["windows"] if w["source_symbol"].startswith(Q["QUICK"])}
    text, = [s for s in C["sections"](image) if s["name"] == ".text"]
    delta = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](image)[1] if f["section"] == ".text"}
    ordered = sorted(frames)
    require(all(frames[a] <= b for a, b in zip(ordered, ordered[1:])), "FDE overlap")
    blinded = bytearray(image)
    for va, row in rows.items():
        require(frames[va] == row["end"], "incorrect FDE extent")
        blinded[va + delta:frames[va] + delta] = bytes(frames[va] - va)
    plans, groups, external = common(bytes(blinded), rows, deps, frames, delta)
    del blinded

    def original(row):
        body = image[row["start"] + delta:row["end"] + delta]
        require(digest(body) == row["target_body_sha256"], "target body")
        return body

    predictions, evidence = predict(groups, plans, rows, original)
    prior, records = [], []
    code, rejected = bytearray(), bytearray()
    counts = Counter()
    for va, (raw, fields, common_dest, neighbors, keys, choices) in plans.items():
        row = rows[va]
        before = registry[row["id"]]
        require(before["source"]["body_sha256"] == digest(raw)
                and before["target_body_sha256"] == row["target_body_sha256"]
                and (before["start"], before["end"]) == (va, frames[va]), "prior placement")
        prior.append(before)
        shared = [field for field in fields if field[3] not in keys]
        base = U["place"](raw, shared, va, common_dest)
        dest = dict(common_dest)
        proposal = predictions.get(va)
        if proposal:
            dest.update(zip(keys, proposal["pair"]))
        proposed = U["place"](raw, [f for f in fields if f[3] in dest], va, dest)
        target = original(row)
        pending, controls = [], []
        for p, k, add, n in fields:
            if n in keys and (not proposal or proposed[p:p+4] != target[p:p+4]):
                pending.append(dict(offset=p, width=4, type=k, addend=add))
                dest.pop(n, None)
            else:
                require(proposed[p:p+4] == target[p:p+4], "incorrect outside placement")
                wrong = struct.pack("<i", dest[n] + 8 + add - va - p)
                require(wrong != target[p:p+4], "shifted binding passed")
                controls.append([p, sum(a != b for a, b in zip(wrong, target[p:p+4]))])
        final = U["place"](raw, [f for f in fields if f[3] in dest], va, dest)
        residual = {i for entry in pending for i in range(entry["offset"], entry["offset"] + 4)}
        differences = [i for i, (a, b) in enumerate(zip(final, target)) if a != b]
        require(set(differences) <= residual and all(final[i] == 0 for i in residual), "raw residual")
        require(bool(pending) == bool(differences), "partial recorded as exact")
        corrupt = bytes([final[0] ^ 1]) + final[1:]
        require(any(a != b and i not in residual for i, (a, b) in enumerate(zip(corrupt, target))),
                "corruption passed")
        record = dict(id=row["id"], start=va, end=frames[va], source_symbol=row["source_symbol"],
                      unlinked_sha256=digest(raw), target_body_sha256=digest(target),
                      source_body_sha256=digest(final), source_offset=len(code), length=len(final),
                      fields=fields, bindings=dest, witnesses=neighbors, prediction=proposal,
                      relocations=pending, differences=differences, shifted_mismatches=controls)
        if proposal and pending:
            record.update(rejected_sha256=digest(proposed), rejected_offset=len(rejected),
                          wrong_bytes=[i for i, (a, b) in enumerate(zip(proposed, target)) if a != b])
            rejected.extend(proposed)
            counts["rejected"] += 1
        if not pending:
            require(proposal and proposed == target, "missing disjoint prediction")
            counts.update(exact=1, exact_bytes=len(final))
        counts.update(bytes=len(raw), equal_before=sum(a == b for a, b in zip(raw, target)),
                      equal_shared=sum(a == b for a, b in zip(base, target)),
                      equal_after=len(raw)-len(differences), differences=len(differences),
                      shared_fields=len(shared), resolved_fields=len(controls), remaining_fields=len(pending))
        require(len(raw) == len(final) == len(target) and row["raw_equal_bytes"]
                == sum(a == b for a, b in zip(raw, target)), "unlinked count")
        code.extend(final)
        records.append(record)
    report = dict(target_sha256=S["TARGET"], baseline_sha256=BASE, inputs=external,
                  groups=evidence, records=records, stats=counts, placed_sha256=digest(code),
                  rejected_sha256=digest(rejected))
    print("groups", len(groups), "witnesses", sum(len(e["witnesses"]) for e in evidence),
          "predicted", len(predictions), "records", len(records))
    print(dict(counts))
    return {"earlier-sort.json": encode(old_sort), "previous.json": encode(prior), "placed.bin": bytes(code),
            "comparison.json": encode(report), "rejected.bin": bytes(rejected)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = replay(args.deps or C["rebuild_harness"](Path(tmp)), args.registry.read_bytes())
    for name, value in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, "changed " + name)
        print(digest(value), name)


if __name__ == "__main__":
    main()
