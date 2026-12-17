"""Check complete BTree FromIterator callers with independently generated helper pools."""
import argparse
import json
from pathlib import Path
import runpy
import math
import struct

import capstone

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-drop-link/rebuild.py"))
C, M, D, G, Y, S, T, F, digest, read, require = (
    B[k] for k in ("C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
FIELDS = "RE-002-node115-btree-iterator-fields"
FIELD_HASHES = {
    "rebuild.py": "fbe6a6254927be0f35decffae2aff1bae7bb5962b2c0fb4b895a45a7e25aa471",
    "comparison.json": "c0a895ecf8647339bd37af6b9d50e5799a22f8e06fc6b6b4ab3e36d2a3b94bbd",
    "previous.json": "3475201ee439616f6e8609a1c10f3c1982f03723be202398510d8f89db8418c6",
    "placed.bin": "6355975847015b0950eaeef1331fcfcc288279cb929d4826ab1f998afca25387",
    "rejected.bin": "8b99bec8e66f1982653a0cc5300de19362a940b41afb5d7176b786a785166a13",
}


def prior(p, facts, archived, originals, prev, r):
    v, n = r["start"], r["bytes"]
    reg = p.reg[v]
    pointer = reg["prior_candidate"]
    index, = pointer["pointer"]
    src, old = reg["source"], originals[index]
    require(pointer["path"].endswith(FIELDS + "/previous.json") and old["id"] == reg["id"] == prev["id"]
            and old["source"]["body_sha256"] == prev["unlinked_sha256"] == r["source_body_sha256"]
            and old["source"]["offset"] == r["source_body_offset"] and
            old["target_body_sha256"] == r["target_body_sha256"] == prev["target_body_sha256"],
            "unlinked pointer")
    off = src["offset"]
    data = archived["placed.bin"][off:off+n]
    native = read(p.text, v, n)
    require(src["path"].endswith(FIELDS + "/placed.bin") and prev["source_offset"] == off and
            digest(data) == src["body_sha256"] == prev["source_body_sha256"] and
            prev["differences"] == [i for i, b in enumerate(data) if b != native[i]], "partial replay")
    if "trial_offset" in prev:
        i = prev["trial_offset"]
        rejected = archived["rejected.bin"][i:i+n]
        require(digest(rejected) == prev["trial_sha256"] and
                prev["missed_indices"] == [j for pos, _, _, name in prev["fields"] if name in prev["rejected"]
                                            for j in range(pos, pos+4) if rejected[j] != native[j]],
                "rejected replay")
    facts["prior_substitutions"].append(dict(prev, before_raw_equal_bytes=r["raw_equal_bytes"],
                                              raw_equal_bytes=n-len(prev["differences"])))


def solve(v, code, fields, fixed, candidates, native):
    """Minimize the whole-FDE distance over a product of disjoint symbol groups."""
    require(set(fixed).isdisjoint(candidates) and set(fixed) | set(candidates) ==
            {name for _, _, _, name in fields}, "complete assignment")
    parts = {name: [] for name in candidates}
    initial = dict(fixed)
    for name, pool in candidates.items():
        require(pool and len(set(pool)) == len(pool), "finite candidate set " + name)
        initial[name] = pool[0]
    baseline = bytearray(code)
    stop = 0
    for j, k, a, name in fields:
        require(j >= stop and j+4 <= len(code) and code[j:j+4] == bytes(4) and k in (2, 4, 9),
                "disjoint rel32 fields")
        stop = j+4
        struct.pack_into("<i", baseline, j, initial[name]+a-v-j)
        if name in parts:
            parts[name].append((j, a-v-j))
    # No measured operand contributes to the planned domains or to a proposed value.
    wanted = int.from_bytes(native, "little")
    base = (int.from_bytes(baseline, "little") ^ wanted).bit_count()
    score = base
    selected = {}
    logs = {}
    for name, pool in candidates.items():
        trial = baseline.copy()
        scores = []
        for q in pool:
            for j, bias in parts[name]:
                struct.pack_into("<i", trial, j, q+bias)
            scores.append((int.from_bytes(trial, "little") ^ wanted).bit_count())
        require(scores[0] == base, "baseline score")
        best = min(scores)
        require(scores.count(best) == 1, f"tied scores at {v:#x} {name}")
        idx = scores.index(best)
        selected[name] = pool[idx]
        score += best-base
        logs[name] = dict(count=len(pool), pool_sha256=digest(struct.pack(f"<{len(pool)}Q", *pool)),
                          first=pool[0], winner=pool[idx], index=idx, minimum=best,
                          scores_sha256=digest(struct.pack(f"<{len(scores)}I", *scores)))
    require(score == 0, f"no solution at {v:#x}, residual {score}")
    final = baseline.copy()
    for name, q in selected.items():
        for j, bias in parts[name]:
            struct.pack_into("<i", final, j, q+bias)
    require(final == native and digest(final) == digest(native), "joint assignment")
    total = math.prod(len(pool) for pool in candidates.values())
    return selected, dict(baseline_sha256=digest(baseline), baseline_bits=base, selected=selected,
                          count=sum(map(len, candidates.values())), product=total, rejected=total-1, axes=logs)


def domains(p, rows, old, facts, fixed):
    """Use only unmeasured FDEs for the secondary helper search."""
    measured = set(rows)
    order = sorted(p.frames)
    rank = {q: i for i, q in enumerate(order)}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(all(p.reg[v]["target_body_sha256"] == rows[v]["target_body_sha256"] for v in measured),
            "protected FDEs")

    def outside(q):
        require(q not in measured, "held-out FDE")
        return read(p.text, q, p.frames[q]-q)

    def related(label):
        sites = {q for q, r in p.reg.items() if label in r["label"] and q not in measured}
        for q in sites:
            r = p.reg[q]
            require(p.frames[q] == r["end"] and digest(outside(q)) == r["target_body_sha256"],
                    "registered outside body")
        return sites

    def anchors(q):
        for i in md.disasm(outside(q), q):
            if i.mnemonic not in ("call", "jmp"):
                continue
            if i.size == 6 and i.bytes[:2] in (b"\xff\x15", b"\xff\x25"):
                yield i.address+6+struct.unpack_from("<i", i.bytes, 2)[0]
            if i.size == 5 and i.bytes[0] in (232, 233):
                yield i.address+5+struct.unpack_from("<i", i.bytes, 1)[0]

    sorts = related("driftsort_main")
    pools = {
        "9from_iter": related("SpecFromIter"),
        "9bulk_push": related("bulk_push"),
        "insertion_sort_shift_left": related("insertion_sort_shift_left"),
        "driftsort_main": {slot for slot, q in p.got.items() if q in sorts},
        "drop_in_place": related("drop_in_place"),
        "bulk_build_from_sorted_iter": related("bulk_build_from_sorted_iter"),
    }
    extra = {role: set() for role in pools}
    for role, radius in (("9from_iter", 16), ("9bulk_push", 8),
                         ("insertion_sort_shift_left", 8), ("drop_in_place", 8)):
        sites = pools[role]
        neighbors = {order[i] for s in sites for i in range(max(0, rank[s]-radius),
                     min(len(order), rank[s]+radius+1))} - sites - measured
        # Carry over stable prefixes from registered exemplars of the same role.
        width = 7 if role == "insertion_sort_shift_left" else 8
        prefixes = {outside(q)[:width] for q in sites if p.frames[q]-q >= width}
        for q in sorted(neighbors):
            body = outside(q)
            if body[:width] not in prefixes:
                continue
            if role == "insertion_sort_shift_left":
                match = body.startswith(bytes.fromhex("488d42ff4839f0"))
            elif role == "9bulk_push":
                match = 1000 <= len(body) <= 5000 and bool(set(anchors(q)) &
                    {fixed["_rjem_malloc"], fixed[old["OOM"]]})
            elif role == "9from_iter":
                match = 128 <= len(body) <= 900 and bool(set(anchors(q)) &
                    {fixed["_rjem_malloc"], fixed["_Unwind_Resume"]})
            else:
                match = 80 <= len(body) <= 320 and fixed["_rjem_sdallocx"] in anchors(q)
            if match:
                extra[role].add(q)
    facts.update(registered={k: sorted(v) for k, v in pools.items()},
                 neighbors={k: sorted(v) for k, v in extra.items()},
                 drift_slots={s: p.got[s] for s in pools["driftsort_main"]})
    return pools, extra


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    old, archives = B["replay"](args.prior / FIELDS, FIELD_HASHES,
        lambda u: u["rebuild"](args.build.resolve(), "gcc", args.previous.read_bytes()))
    previous = json.loads(archives["comparison.json"])
    previous_rows = {r["start"]: r for r in previous["records"]}
    originals = json.loads(archives["previous.json"])
    facts.update(inputs={FIELDS: FIELD_HASHES}, finite_only=[], nearest_exact=[], helpers={},
                 previous_registry_sha256=old["BASE"])
    rows, raw = C["census"](p, args, facts,
        lambda r: r["family"] == "btree" and "9from_iter17h" in r["source_symbol"])
    require(set(rows) == set(previous_rows) and len(rows) == 225, "iterator callers")
    fixed = previous["outside"]["fixed"]
    pools, extra = domains(p, rows, old, facts, fixed)
    B["symbols"](p, args.build)
    compiled, predicted, controls, plan = {}, {}, set(), {}
    for v, r in rows.items():
        history = previous_rows[v]
        prior(p, facts, archives, originals, history, r)
        group, hits = G["section"](p, *p.symbols[r["source_symbol"]])
        C["register"](p, facts, r, raw, group, hits)
        compiled[digest(group[2])] = group
        choices, aliases = {}, {}
        for name, item in history["choices"].items():
            role = old["role"](name)
            aliases[name] = {q for symbol in item.get("helpers", [])
                             for shape in previous["outside"]["candidates"][symbol] for q, _ in shape["hits"]}
            options = pools[role] | extra[role] | aliases[name]
            first = item["predicted"]
            if first is not None:
                require(first in options or (role == "driftsort_main" and p.got[first] not in rows),
                        "original nearest or adjacent")
                options.add(first)
            require(options.isdisjoint(rows), "outside trial set")
            choices[name] = sorted(options, key=lambda q: (
                q != first, q not in aliases[name], q not in pools[role], abs(p.got.get(q, q)-v), q))
        plan[v] = group, history, choices, aliases
    for v, (group, history, choices, aliases) in plan.items():
        fields = history["fields"]
        common = {name: fixed[name] for _, _, _, name in fields if name in fixed}
        chosen, log = solve(v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        require(all({**common, **chosen}[name] == q for name, q in history["bindings"].items()),
                "confirmed historical proposals")
        (facts["finite_only"] if log["baseline_bits"] else facts["nearest_exact"]).append(v)
        facts["trials"][v] = log
        links = []
        for ref, (j, k, add, name) in zip(group[3], fields, strict=True):
            require(ref[:3] == (j, k, add), "compiler reference")
            if name in common:
                q = common[name]
                link = F["field"](ref, "GOT" if k == 9 else "import", q, name)
            else:
                role = old["role"](name)
                q = chosen[name]
                loc = p.got[q] if k == 9 else q
                require(loc in p.frames and loc not in rows, "external helper")
                if q in aliases[name]:
                    evidence = "compiler variant"
                elif q in pools[role]:
                    evidence = "registered family"
                elif q in extra[role]:
                    evidence = "neighbor"
                else:
                    require(q == history["choices"][name]["predicted"], "independent GOT proposal")
                    evidence = "adjacent GOT"
                facts["helpers"][loc] = dict(end=p.frames[loc], sha256=digest(
                    read(p.text, loc, p.frames[loc]-loc)))
                link = F["field"](ref, "GOT" if k == 9 else "callee", q, name)
                link.update(origin=evidence, family=role, basis="nearest" if not log["baseline_bits"]
                            else "whole-body trial")
                alternatives = [a for a in choices[name][:2] if a != q]
                if alternatives:
                    controls.add((v, j, alternatives[0]))
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("previous", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
