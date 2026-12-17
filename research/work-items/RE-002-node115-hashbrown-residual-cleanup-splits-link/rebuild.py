"""Place BTreeMap splits with multiple cleanup destinations."""
import argparse
import hashlib
import itertools
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
R = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-splits-link/rebuild.py"))
M, D, G, Y, S, T, F, digest, read, require = (
    R[k] for k in ("M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
SITES = (
    "rsc6_l1deque_e", "rsc3_dynbox_b", "rsc5_dequemap_rv3", "rsc4_l1glue_f",
    "rsc3_strmaps_a", "rsc5_enumglue_g", "rsc4_l1glue_rv2", "rsc6_enumvec_t",
    "rsc4_l1glue_rv3", "rsc5_kvnode_rv2", "rsc4_glue2_a", "rsc5_enumglue_e",
    "rsc6_nearhit_k", "rsc2_a1_ins2", "rsc5_dequemap_n", "rsc4_nearev_db",
    "rsc4_l1glue_rv1", "rsc3_btdrops_a", "rsc2_a2_mx",
)


def parameters(p, v, group, table):
    obj, t, code, refs = group
    operands = []
    variables = {}
    for ref in refs:
        j, k, a, s = ref
        if k == 2:
            opts, role, support = D["constants"](p, obj, ref, table)
            key = role
        else:
            opts, role, support = Y["options"](p, obj, ref, {})
            require(len(opts) == 1 or role == "callee", "only direct code is ambiguous")
            key = None
            if len(opts) > 1:
                x, y = p.resolve(obj, s)
                key = x.get_section(y["st_shndx"]).name
        if len(opts) > 1:
            proposed = variables.setdefault(key, opts)
            if k != 2:
                require(proposed == opts, "same-symbol calls agree on available destinations")
        else:
            key = None
        operands.append((ref, key, opts, role, support))
    return operands, variables


def search(p, v, group, table, facts, controls):
    obj, t, code, refs = group
    operands, variables = parameters(p, v, group, table)
    # Precompute the displacement list for each variable independently.
    # A single symbol must receive one destination across the entire FDE.
    raw = bytearray(code)
    tables = {}
    for key in [None, *variables]:
        choices = [None] if key is None else variables[key]
        variants = {}
        for choice in choices:
            placements = []
            for (j, k, a, s), name, opts, _, _ in operands:
                if name != key:
                    continue
                if choice is None:
                    dst, = opts
                elif k == 2:
                    dst = min(opts, key=lambda q: (abs(q-choice), q))
                else:
                    dst = choice
                placements.append((j, dst, struct.pack("<i", dst-v-j+a)))
            variants[choice] = placements
        tables[key] = variants
    # Retain a digest of every trial in product order. Prefix caching
    # changes no byte seen by the SHA-256 function.
    for j, q, buf in tables.pop(None)[None]:
        raw[j:j+4] = buf
    first = min(j for data in tables.values() for fields in data.values() for j, _, _ in fields)
    prefix = hashlib.sha256(raw[:first])
    suffix = memoryview(raw)[first:]
    target = bytes.fromhex(p.rows[v]["target_body_sha256"])
    choices = list(tables)
    checks = hashlib.sha256()
    winners = []
    count = 0
    for trial in itertools.product(*(tables[name] for name in choices)):
        for name, option in zip(choices, trial, strict=True):
            for j, q, buf in tables[name][option]:
                raw[j:j+4] = buf
        current = prefix.copy()
        current.update(suffix)
        value = current.digest()
        checks.update(value)
        count += 1
        if value == target:
            winners.append((count-1, dict(zip(choices, trial, strict=True))))
    require(len(winners) == 1, f"one complete placement at {v:#x} among {count}")
    index, winner = winners[0]
    facts["trials"][v] = dict(count=count, sequence_sha256=checks.hexdigest(), index=index,
                              variables=[dict(variable=T["report_name"](k), choices=variables[k], selected=winner[k])
                                         for k in choices])
    selected = {j: q for name, a in winner.items() for j, q, b in tables[name][a]}
    links = []
    for ref, key, opts, role, support in operands:
        j = ref[0]
        dst = selected[j] if key is not None else opts[0]
        f = F["field"](ref, role, dst, support)
        if key is not None:
            f["basis"] = "whole-body trial"
        controls.update((v, j, q) for q in opts if q != dst)
        links.append(f)
    return links, []


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    table = D["locations"](p)
    rows, raw = R["select"](p, args, facts, SITES)
    require(sum(map(len, rows.values())) == 36 and set(rows) == set(SITES), "remaining insertion splits")
    compiled, predicted, controls = {}, {}, set()
    for h in SITES:
        for v, group in R["load"](p, args, facts, h, rows[h], raw, compiled):
            predicted[v] = search(p, v, group, table, facts, controls)
    R["history"](p, args, facts, compiled, predicted)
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
