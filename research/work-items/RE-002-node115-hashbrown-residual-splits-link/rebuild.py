"""Resolve the insertion split families from three retained BTreeMap harnesses."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
M = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-map-splits-link/rebuild.py"))
D, G, Y, U, S, T, F, digest, read, require = (
    M[k] for k in ("D", "G", "Y", "U", "S", "T", "F", "digest", "read", "require")
)
IMPORTS = "RE-002-node115-sysroot-imports-link"
IMPORT_STAMPS = ("191d0ef33c66952d1e426e69d1ee39b82cef310195e5be96d28341aac3df669e",
                 "c365a41b8c3b00783de54e1d5591dd29561bd99829fd6242ec25267245b6cd0d")
PEERS = "RE-002-node115-sysroot-peer-relocations"
PEER_STAMPS = ("19adf5d7dbf7ee62abbaf7c06ee2b2b3fa5e312f5b92ddf4b9cbc57fd4406a09",
               "ec28a2cf4b6b38b14c0e516d24ab5ee068358e18c389cfad5953a77e991c3a34",
               "5f6429aebc1b1e1bb31cd22c4c74319343579236997e8eb6b5449dcb690295c5")
SITES = ("rsc4_btnode_a", "rsc3_nestedmaps_c", "rsc2_a1_ins")


def history(p, args, facts, compiled, predicted):
    for family, names, stamps in (
            (IMPORTS, ("linked-code.bin", "linked-comparison.json"), IMPORT_STAMPS),
            (PEERS, ("placed.bin", "comparison.json", "rejected.bin"), PEER_STAMPS)):
        blobs = [(args.prior / family / name).read_bytes() for name in names]
        require(tuple(map(digest, blobs)) == stamps and json.loads(blobs[1])["target_sha256"] == S["TARGET"],
                "earlier comparison")
        facts["inputs"][family] = stamps
        for r in json.loads(blobs[1])["records"]:
            v = r["start"]
            if v not in p.rows:
                continue
            prior = p.reg[v]
            src = prior["source"]
            key = p.rows[v]["source"]["body_sha256"]
            n = p.frames[v]-v
            off = src["offset"]
            require(r["end"] == p.frames[v] and prior["id"] == r["id"] and src["path"].endswith(family+"/"+names[0])
                    and r["target_body_sha256"] == prior["target_body_sha256"] and off == r["source_offset"]
                    and src["body_sha256"] == r["source_body_sha256"] and r["unlinked_sha256"] == key,
                    "registered partial source")
            native = read(p.text, v, n)
            code, refs = compiled[key][2:]
            unresolved = {q["offset"] for q in r["relocations"]}
            original = bytearray(code)
            trial = bytearray(code)
            if family == IMPORTS:
                dests = [f["destination"] for f in predicted[v][0]]
                require(r["placed"] == [j for j, *_ in refs if j not in unresolved], "earlier imports")
            else:
                dests = r["destinations"]
            for (j, k, a, s), q in zip(refs, dests, strict=True):
                struct.pack_into("<i", trial, j, q-v-j+a)
                if j not in unresolved:
                    original[j:j+4] = trial[j:j+4]
            require(original == blobs[0][off:off+n] and digest(original) == src["body_sha256"] and
                    r.get("before", r.get("before_raw_equal_bytes")) == p.rows[v]["original_equal"] and
                    r.get("after", r.get("raw_equal_bytes")) == sum(a == b for a, b in zip(native, original, strict=True)),
                    "prior partial and equality count")
            if family == PEERS:
                at = r["rejected_offset"]
                require(trial == blobs[2][at:at+n] and digest(trial) == r["trial_sha256"], "earlier rejection")
                for tag, data in (("trial", trial), ("raw", original)):
                    require(r[tag+"_difference_offsets"] == [i for i, b in enumerate(data) if native[i] != b],
                            "earlier differences")
            facts["prior_substitutions"].append(r)
    require(len(facts["prior_substitutions"]) == len(p.rows), "all previous partials")


def select(p, args, facts, sites):
    records, raw = M["census"](args, facts)
    rows = defaultdict(list)
    for r in records:
        v = r["start"]
        reg = p.reg.get(v)
        if r["harness"] not in sites or "insert_recursing" not in r["generic"] or reg is None:
            continue
        if reg["source"]["body_sha256"] == reg["target_body_sha256"] or not reg["id"].startswith("node115-rsc-"):
            facts["excluded"].append(v)
        else:
            require(reg["id"] == f"node115-rsc-{v:x}" and r["end"] == p.frames[v] and r["dependency"] ==
                    reg["dependency"] == "rust-alloc" and r["target_body_sha256"] == reg["target_body_sha256"],
                    "sysroot family")
            rows[r["harness"]].append(r)
    return rows, raw


def load(p, args, facts, name, rows, source, compiled):
    place = args.build / (name if name == "rsc4_btnode_a" else "sites") / "x86_64-unknown-linux-gnu/release/deps"
    paths = {r["object"] for r in rows}
    program, = {f.split(".")[0] for f in paths}
    files = sorted(x for x in sorted(place.glob(program+".*.rcgu.o"))
                   if x.name.split(".")[1].startswith(("hl_", "std-", "core-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    for r in rows:
        v = r["start"]
        obj, t = p.symbols[r["symbol"]]
        group, hits = G["section"](p, obj, t)
        off, n = r["source_offset"], r["end"]-v
        key = r["source_body_sha256"]
        require(obj.filename == r["object"] and digest(group[2]) == key and v in hits and
                source[off:off+n] == group[2] and not r["tls"], "whole recorded source member")
        require([(u["offset"], u["kind"], u["addend"], u["width"]) for u in r["relocations"]] ==
                [(j, k, a, 4) for j, k, a, _ in group[3]], "relocation layout")
        G["register"](p, v, group, facts)
        facts["sources"][v].update(candidates=hits, harness=name, original_offset=off, name=T["report_name"](t.name))
        compiled[key] = group
        yield v, group


def predict(p, v, group, table, facts, controls):
    obj, t, code, refs = group
    edges = []
    for ref in refs:
        j, k, a, s = ref
        if k == 2:
            opts, role, support = D["constants"](p, obj, ref, table)
            dest = opts[0] if len(opts) == 1 else None
        else:
            opts, role, support = Y["options"](p, obj, ref, {})
            require(len(opts) == 1 or role == "callee", "ambiguous direct function only")
            dest = opts[0] if len(opts) == 1 else D["L"]["nearest"](v, opts)
        edges.append((ref, dest, opts, role, support))
    links, unresolved = D["link"](p, v, group, edges, facts, controls)
    for f in links:
        if f["basis"] == "observer path":
            f["basis"] = "nearest compatible FDE"
    return links, unresolved


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    table = D["locations"](p)
    rows, raw = select(p, args, facts, SITES)
    require([len(rows[h]) for h in SITES] == [29, 8, 5], "all open sites")
    compiled, predicted, controls = {}, {}, set()
    for h in SITES:
        for v, group in load(p, args, facts, h, rows[h], raw, compiled):
            predicted[v] = predict(p, v, group, table, facts, controls)
    history(p, args, facts, compiled, predicted)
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
