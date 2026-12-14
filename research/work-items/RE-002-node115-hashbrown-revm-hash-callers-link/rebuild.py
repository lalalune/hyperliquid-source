"""Link Wave 18 FoldHash callbacks with Nibbles and fixed-array inputs."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
C = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-siphash-callers-link/rebuild.py"))
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-revm-array-link/rebuild.py"))
H, G, Y, U, S, T, F, digest, read, require = (
    C[k] for k in ("H", "G", "Y", "U", "S", "T", "F", "digest", "read", "require")
)
VENDOR = "RE-002-i3929-vendor-peer-relocations"
STAMPS = ("470b20b3b86df477e9c827ad49f4d3bc38219b1088d1cfd0f15323008bd93386",
          "92a0a62f73a7d37223c2b43ebefc835de1ad0582d0196328566a76d518793fae")
CHRONO = "37690e7949be4b08e72f42c30d9ebd120eb711f37648c5c1c9a0692d1013454e"
ARRAYS = "d8ad73c4d62ad05069d497c7271dc2822ad71b263944325040c874b51e78ba84"
PREFIX = "hl_node115_revm_w18_bin-abc515742758904a."
OBJECT = PREFIX + "alloy_consensus-5a8cc7193badfec4.alloy_consensus.b927d5444dad07cb-cgu.12.rcgu.o.rcgu.o"
FOLD = PREFIX + "foldhash-fee8f19b511af47e.foldhash.903e36ca517d9bb7-cgu.0.rcgu.o.rcgu.o"
UNIT = "126958411d2e349ae3a2b76254a7cd94e84fd9bc916ec95ee4660a56a6c7f51f"
HASH = "_ZN4core4hash11BuildHasher8hash_one17h0c05074ab5210fa1E"


def prepare(p, args, facts):
    files = [args.build / file for file in (OBJECT, FOLD)]
    require([digest(f.read_bytes()) for f in files] == [UNIT, H["FOLD"]], "compiler objects")
    p.symbols, _ = T["objects"](files)
    data, blob = [(A["W18"] / name).read_bytes() for name in ("census.json", "bodies.bin")]
    require((digest(data), digest(blob)) == (A["CENSUS"], A["ARCHIVE"]) and
            digest((A["W18"] / "harness/Cargo.lock").read_bytes()) == A["LOCK"], "Wave 18 members")
    facts.update(census=A["CENSUS"], lock=A["LOCK"], members={OBJECT: UNIT, FOLD: H["FOLD"]},
                 chrono=CHRONO, arrays=ARRAYS)
    group, hits = G["section"](p, *p.symbols[HASH])
    rows = {r["start"]: r for r in json.loads(data)["windows"] if r["source_symbol"] == HASH}
    require(set(hits) == set(rows) and len(rows) == 9, "all normalized copies")
    for v, row in sorted(rows.items()):
        if p.reg[v]["source"]["body_sha256"] == p.reg[v]["target_body_sha256"]:
            facts["excluded"].append(v)
        else:
            C["source"](p, row, files[0], HASH, blob, facts)
    (_, _, _, storage), (_, _, _, key) = group[3]
    obj, t = p.resolve(group[0], storage)
    require(obj.filename == FOLD and storage.name == facts["seed"]["static"] and t["st_size"] == 56 and
            obj.get_section(t["st_shndx"])["sh_type"] == "SHT_NOBITS", "global storage")
    obj, t = p.resolve(group[0], key)
    require("nybbles..nibbles..Nibbles" in t.name, "compiler payload")
    chrono = PACKET.parent / "RE-002-node115-chrono-uint-wave18-census"
    original = (chrono / "census.json").read_bytes()
    require(digest(original) == CHRONO, "chrono and uint comparison")
    row, = [r for r in json.loads(original)["windows"] if r["start"] == 0x143ad10]
    require(row["crate_version"] == "0.4.8" and row["crate"] == "nybbles", "registered sibling")
    inner = C["source"](p, row, files[0], T["report_name"](t.name), (chrono / "bodies.bin").read_bytes(), facts)
    facts["sibling_symbol"] = row["source_symbol"]
    require(len(p.rows) == 9 and len(facts["excluded"]) == 1, "disjoint row count")
    return group, inner


def callbacks(p, facts, inner):
    arrays = G["peer"](p, "revm-array", ARRAYS, lambda v, r: r["length"] == 127)
    slots = {f["destination"] for r in arrays.values() for f in r["fields"]}
    slot, = slots
    ref, = inner[3]
    x, y = p.resolve(inner[0], ref[3])
    require("hash_bytes_long" in y.name and x.filename == FOLD and y["st_size"] == 563 and
            p.frames[p.got[slot]]-p.got[slot] == 563, "long hash helper")
    original = set(facts["sources"][0x143ad10]["candidates"])
    require(len(original) == 5 and len(arrays) == 8 and original.isdisjoint(arrays), "five and eight callbacks")
    for v in original.difference(p.rows):
        require(digest(read(p.text, v, 127)) == p.reg[v]["source"]["body_sha256"] ==
                p.reg[v]["target_body_sha256"] and
                struct.unpack("<i", read(p.text, v+ref[0], 4))[0] == slot-v-ref[0]+ref[2], "exact Nibbles peers")
    f = F["field"](ref, "long hash", slot, dict(resolved=p.got[slot], references=sorted(arrays)))
    f["basis"] = "outside"
    facts.update(nibbles=sorted(original), array_members=sorted(arrays))
    return sorted(original.union(arrays)), f


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    facts.update(seed=Y["W"]["I"]["seed"](p), trials={})
    group, inner = prepare(p, args, facts)
    compiled = {digest(g[2]): g for g in (group, inner)}
    C["corroborate"](p, args.prior / VENDOR, STAMPS, facts, compiled)
    choices, long_call = callbacks(p, facts, inner)
    predicted = {0x143ad10: ([long_call], [])}
    seed = facts["seed"]["slot"]
    controls = {(0x143ad10, long_call["offset"], seed)}
    first, second = group[3]
    winners = set()
    for v in sorted(set(p.rows).difference(predicted)):
        attempts = []
        for q in choices:
            trial = bytearray(group[2])
            for ref, dst in ((first, seed), (second, q)):
                struct.pack_into("<i", trial, ref[0], dst-v-ref[0]+ref[2])
            attempts.append(dict(dst=q, sha256=digest(trial)))
        selected, = [w["dst"] for w in attempts if w["sha256"] == p.rows[v]["target_body_sha256"]]
        facts["trials"][v] = attempts
        winners.add(selected)
        f = F["field"](first, "seed", seed, facts["seed"]["storage"])
        f["basis"] = "outside"
        role = "Nibbles" if selected in facts["nibbles"] else "array"
        g = F["field"](second, role, selected, dict(substituted=role == "array", choices=choices))
        g["basis"] = "whole-body trial"
        predicted[v] = [f, g], []
        controls.update((v, second[0], q) for q in choices if q != selected)
        controls.add((v, first[0], long_call["destination"]))
    require(len(winners) == 8 and len(winners.intersection(facts["nibbles"])) == 4, "distinct callbacks")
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
