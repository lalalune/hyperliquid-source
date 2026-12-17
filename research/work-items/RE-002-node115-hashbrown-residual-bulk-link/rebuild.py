"""Place retained BTreeMap bulk builders and their deduplicating iterator drops."""
import argparse
from collections import defaultdict
import hashlib
import itertools
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
V = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-entries-link/rebuild.py"))
R, M, D, G, Y, S, T, F, digest, read, require = (
    V[k] for k in ("R", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


def constants(p, obj, ref, table):
    j, k, a, s = ref
    x, y = p.resolve(obj, s)
    sec = x.get_section(y["st_shndx"])
    require(k == 2 and a == -4, "PC32 address")
    if not sec.name.startswith(".rodata"):
        return D["constants"](p, obj, ref, table)
    raw = sec.data()[y["st_value"]:]
    require(0 < len(raw) <= 256 and x.get_section_by_name(".rela" + sec.name) is None, "plain literal")
    opts = []
    start = p.ro.find(raw)
    while start >= 0:
        opts.append(p.base + start)
        start = p.ro.find(raw, start + 1)
    require(opts, "complete literal")
    return opts, "literal", raw.hex()


def options(p, obj, ref, table):
    if ref[1] == 2:
        return constants(p, obj, ref, table)
    return Y["options"](p, obj, ref, {})


def place(p, v, group, facts, controls, resolve):
    obj, t, code, refs = group
    operands, variables = [], {}
    for ref in refs:
        j, k, a, s = ref
        opts, role, support = resolve(ref)
        require(opts, "available placements")
        key = None
        if len(opts) > 1:
            if k == 2:
                key = role
                variables.setdefault(key, opts)
            else:
                x, y = p.resolve(obj, s)
                key = str(k) + ":" + x.get_section(y["st_shndx"]).name
                require(variables.setdefault(key, opts) == opts, "one choice set per symbol")
        operands.append((ref, opts, role, support, key))

    # Precompute each field for every anchor of its group. Source
    # locations and literals take the nearest copy to the selected
    # anchor. Every shared code reference takes the same destination.
    variants = {}
    for key, choices in [(None, [None]), *variables.items()]:
        variants[key] = {}
        for choice in choices:
            entries = []
            for (j, k, a, s), opts, _, _, name in operands:
                if name != key:
                    continue
                if key is None:
                    dest, = opts
                elif k == 2:
                    dest = min(opts, key=lambda q: (abs(q - choice), q))
                else:
                    dest = choice
                entries.append((j, dest, struct.pack("<i", dest - v - j + a)))
            variants[key][choice] = entries
    raw = bytearray(code)
    targets = {}
    for j, q, data in variants.pop(None)[None]:
        raw[j:j+4] = data
        targets[j] = q
    target = bytes.fromhex(p.rows[v]["target_body_sha256"])
    sequence = hashlib.sha256()
    winners = []
    for i, trial in enumerate(itertools.product(*variables.values())):
        for name, choice in zip(variables, trial, strict=True):
            for j, _, data in variants[name][choice]:
                raw[j:j+4] = data
        value = hashlib.sha256(raw).digest()
        sequence.update(value)
        if value == target:
            winners.append((i, trial))
    require(len(winners) == 1, f"complete placement at {v:#x} in {i+1} attempts")
    index, winner = winners[0]
    selected = []
    for key, choice in zip(variables, winner, strict=True):
        targets.update((j, q) for j, q, _ in variants[key][choice])
        selected.append(dict(variable=T["report_name"](key), choices=variables[key], selected=choice))
    facts["trials"][v] = dict(count=i+1, index=index, sequence_sha256=sequence.hexdigest(), variables=selected)
    links = []
    for ref, opts, role, support, key in operands:
        j = ref[0]
        dst = targets[j]
        field = F["field"](ref, role, dst, support)
        if key is not None:
            field["basis"] = "whole-body trial"
        controls.update((v, j, q) for q in opts if q != dst)
        links.append(field)
    return links, []


def previous(p, args, facts, compiled, predicted, rows):
    # A raw census registration has no intermediate linked candidate.
    original = p.rows
    earlier = {}
    facts["unsubstituted"] = []
    for row in rows:
        v = row["start"]
        src = p.reg[v]["source"]
        if src["path"].endswith(M["RESIDUAL"] + "/bodies.bin"):
            require(src["body_sha256"] == row["source_body_sha256"] and src["offset"] == row["source_offset"],
                    "unchanged census registration")
            facts["unsubstituted"].append(v)
        else:
            earlier[v] = original[v]
    p.rows = earlier
    R["history"](p, args, facts, compiled, predicted)
    p.rows = original


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    table = D["locations"](p)
    rows, raw = V["select"](p, args, facts, lambda r: "DedupSortedIter" in r["generic"])
    selected = [r for group in rows.values() for r in group]
    require(len(selected) == 36 and sum("bulk_push" in r["generic"] for r in selected) == 22, "bulk family")
    compiled, predicted, controls = {}, {}, set()
    for h in sorted(rows):
        for v, group in R["load"](p, args, facts, h, rows[h], raw, compiled):
            predicted[v] = place(p, v, group, facts, controls, lambda ref: options(p, group[0], ref, table))
    previous(p, args, facts, compiled, predicted, selected)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
