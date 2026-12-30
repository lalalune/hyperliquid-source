"""Link the remaining Foundation map insert_recursing bodies against Linux node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
D = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-observer-tree-link/rebuild.py"))
H, G, Y, U, S, T, F, digest, read, require = (
    D[k] for k in ("H", "G", "Y", "U", "S", "T", "F", "digest", "read", "require")
)
BASE = "fe91e146472209b3f77b7450a8550b56d1b33a076c0619408bc0cfee181eb020"
HELPERS = "RE-001-node115-foundation-map-helpers"
STAMPS = ("a2fcb6b0ff1c2cfa35aa0fbeea16623a7a25e56d2d98d42a0369a4d929c7d2e1",
          "78ce0c7c6f812ebd761c63fc1fff22355c883c0520262d4095b5a60a9eab6863",
          "e5dbe6c12262cfb80dfa4c65aaecae7bfd4f418dc606d138effe1020c70a5ecd")


RESIDUAL = "RE-002-node115-sysroot-residual-census"
RESIDUAL_STAMPS = ("38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf",
                   "2f6df753c73de0242118fe37f2cd18dd29ce7842b1ace3729c4da7fccb633d14")


def census(args, facts):
    path = args.prior / RESIDUAL
    data, source = [(path / n).read_bytes() for n in ("census.json", "bodies.bin")]
    require((digest(data), digest(source)) == RESIDUAL_STAMPS and
            json.loads(data)["target"]["sha256"] == S["TARGET"], "sysroot input")
    facts.setdefault("inputs", {})[RESIDUAL] = RESIDUAL_STAMPS
    return json.loads(data)["records"], source


def aliases(p, args, facts, compiled):
    rows, raw = census(args, facts)
    other = {}
    for r in rows:
        v = r["start"]
        if v not in p.rows:
            continue
        prior = p.reg[v].get("prior_candidate", {})
        if not prior.get("id", "").startswith("node115-rsc-"):
            continue
        key = p.rows[v]["source"]["body_sha256"]
        off = r["source_offset"]
        require(prior["source"]["body_sha256"] == key == r["source_body_sha256"] and
                prior["source"]["offset"] == off and prior["target_body_sha256"] == r["target_body_sha256"] ==
                p.rows[v]["target_body_sha256"] and r["end"] == p.frames[v] and
                compiled[key][2] == raw[off:off+r["end"]-v], "prior sysroot representative")
        other[v] = dict(id=prior["id"], offset=off, sha256=key)
    require(len(other) == 5, "five prior sysroot candidates")
    facts["aliases"] = other


def registry(p, args):
    raw = args.registry.read_bytes()
    require(digest(raw) == BASE, "pinned registry")
    p.reg = {r["start"]: r for r in json.loads(raw)["windows"] if r["target"] == "node115"}
    cs = U["W"]["capstone"]
    p.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    p.rows, p.got_options, p.starts = {}, {}, sorted(p.frames)
    U["W"]["A"]["imports"](p)
    U["Q"]["global_slot"](p, "bcmp")
    p.alloc_error = U["anchor"](p, "alloc::alloc::handle_alloc_error")
    return dict(baseline_sha256=BASE, excluded=[], sources={}, prior_substitutions=[], trials={})


def corroborate(p, path, stamps, facts, compiled):
    raw, db = (path / "placed.bin").read_bytes(), (path / "comparison.json").read_bytes()
    require((digest(raw), digest(db)) == stamps and json.loads(db)["target_sha256"] == S["TARGET"],
            "previous partial evidence")
    facts["previous"] = stamps
    reports = {r["start"]: r for r in json.loads(db)["records"] if r["start"] in p.rows}
    for v, row in p.rows.items():
        key = row["source"]["body_sha256"]
        prior = p.reg[v]["source"]
        if prior["body_sha256"] == key:
            require(v not in reports, "no earlier substitution")
            continue
        r = reports[v]
        obj, t, code, refs = compiled[key]
        native = read(p.text, v, len(code))
        placed, trial = bytearray(code), bytearray(code)
        remaining = {f["offset"] for f in r["relocations"]}
        for (j, k, a, s), q in zip(refs, r["destinations"], strict=True):
            struct.pack_into("<i", trial, j, q-v-j+a)
            if j not in remaining:
                placed[j:j+4] = trial[j:j+4]
        off = r["source_offset"]
        require(r["id"] == row["id"] and r["unlinked_sha256"] == key and
                r["before_raw_equal_bytes"] == row["original_equal"] and r["trial_sha256"] == digest(trial) and
                r["source_body_sha256"] == prior["body_sha256"] == digest(placed) and
                off == prior["offset"] and placed == raw[off:off+len(code)], "prior and rejected operands")
        for tag, data in (("raw", placed), ("trial", trial)):
            require(r[tag+"_difference_offsets"] == [j for j, b in enumerate(data) if b != native[j]],
                    "previous mismatch positions")
        facts["prior_substitutions"].append(r)
    require(len(facts["prior_substitutions"]) == 1, "one prior partial")


def resolve(p, args, facts):
    Y["archive"](args, HELPERS, STAMPS, facts)
    path = args.prior / HELPERS
    contents = json.loads((path / "records.json").read_bytes())
    source = bytes.fromhex((path / "rebuilt.hex").read_text(encoding="utf-8"))
    all_rows = {r["start"]: r for r in contents["records"]+contents["rechecked"]}
    candidates = {v: r for v, r in all_rows.items() if "insert_recursing" in r["symbol"]}
    files = sorted(x for x in args.build.glob("map_probe-*.rcgu.o")
                   if x.name.split(".")[1].startswith(("foundation_map_replay-", "std-", "alloc-", "core-")))
    p.symbols, _ = T["objects"](files)
    groups = defaultdict(list)
    for obj, t in p.symbols.values():
        if "16insert_recursing" in t.name and t["st_info"]["type"] == "STT_FUNC":
            group, hits = G["section"](p, obj, t)
            groups[digest(group[2])].append((group, hits))
    compiled = {}
    for v, r in sorted(candidates.items()):
        reg = p.reg[v]
        n = r["end"]-v
        require(p.frames[v] == reg["end"] == r["end"] and
                digest(read(p.text, v, n)) == r["target_body_sha256"] == reg["target_body_sha256"], "original target")
        if reg["source"]["body_sha256"] == reg["target_body_sha256"]:
            facts["excluded"].append(v)
            continue
        current = reg["source"]
        key = r["source_body_sha256"]
        src = current if current["body_sha256"] == key else reg["prior_candidate"]["source"]
        off = r["source_offset"]
        group, hits = sorted(groups[key], key=lambda g: g[0][1].name)[0]
        layout = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(v in hits and src["body_sha256"] == key and src["offset"] == off and
                source[off:off+n] == group[2] and layout == [(j, k, a) for j, k, a, s in group[3]],
                "original split section and fields")
        G["register"](p, v, group, facts)
        facts["sources"][v].update(candidates=hits, original_offset=off,
                                    equivalent_symbols=sorted(T["report_name"](g[1].name) for g, _ in groups[key]))
        compiled[key] = group
    require(len(candidates) == 74 and len(p.rows) == 11 and len(compiled) == 10, "unresolved family")
    return all_rows, compiled


def outside_entry(p, v, rows):
    entry = rows[v]["parents"][0]
    q, j = entry["parent"], entry["offset"]
    r = rows[q]
    require(q not in p.rows and p.frames[q] == r["end"] and "insert_entry" in r["symbol"] and
            digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"], "outside insertion")
    direct = [(f["offset"], f["destination"]) for f in r["bindings"]
              if f["kind"] == 4 and f["destination"] in p.frames]
    require(direct[0] == (j, v) and len(direct) in (1, 3) and
            all(read(p.text, q+i-1, 5) == b"\xe8"+struct.pack("<i", dst-q-i-4) for i, dst in direct),
            "parent call order")
    return dict(va=q, calls=direct, sha256=r["target_body_sha256"])


def related(p, q):
    def calls(addr):
        return [dst for _, dst in p.inspect(addr)[0]]
    shared = calls(q)
    n = p.frames[q]-q
    require(shared, "inner drop targets")
    # In this cohort the pair wrapper is within six bytes of the
    # value destructor's length, with the same nested calls.
    opts = sorted(v for k in range(n-6, n+7) for v in p.by_length[k]
                  if v != q and v not in p.rows and abs(v-q) < 0x20000 and calls(v) == shared)
    require(opts, "paired cleanup sites")
    return opts, shared


def operands(p, group, parent, table):
    obj, t, code, refs = group
    links = []
    values = []
    for ref in refs:
        j, k, a, s = ref
        if k == 4 and s.name not in p.imports:
            x, y = p.resolve(obj, s)
            values.append(x.get_section(y["st_shndx"]).name)
    if values:
        require(len(values) == 7 and len(parent["calls"]) == 3 and values.count(values[0]) >= 6,
                "shared cleanup on unwind paths")
        single = parent["calls"][1][1]
        independent = sorted({dst for _, dst in parent["calls"][1:]})
    for ref in refs:
        j, k, a, s = ref
        if k == 2:
            opts, role, support = D["constants"](p, obj, ref, table)
            dst = opts[0] if len(opts) == 1 else None
        elif k == 4 and s.name not in p.imports:
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            support = dict(name=T["report_name"](sec.name), compiler=digest(sec.data()), length=len(sec.data()),
                           parent=parent["va"])
            if sec.name == values[0]:
                dst, opts, role = single, independent, "value"
            else:
                opts, nested = related(p, single)
                support.update(candidates=opts, nested=nested)
                dst, role = None, "pair"
        else:
            opts, role, support = Y["options"](p, obj, ref, {})
            dst, = opts
        links.append((ref, dst, opts, role, support))
    return links


def compare(args):
    p = S["Placement"](args.build)
    facts = registry(p, args)
    rows, compiled = resolve(p, args, facts)
    corroborate(p, args.prior / H["EARLIER"], (H["PLACED"], H["DETAIL"]), facts, compiled)
    aliases(p, args, facts, compiled)
    U["outside"](p)
    table = D["locations"](p)
    controls, predicted = set(), {}
    facts["parents"] = {}
    for v in sorted(p.rows):
        group = compiled[p.rows[v]["source"]["body_sha256"]]
        parent = outside_entry(p, v, rows)
        facts["parents"][v] = parent
        choices = operands(p, group, parent, table)
        predicted[v] = D["link"](p, v, group, choices, facts, controls)
        for f in predicted[v][0]:
            if f["role"] == "value":
                f["basis"] = "outside insertion"
            elif f["role"] == "pair":
                f["basis"] = "whole-body trial"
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
