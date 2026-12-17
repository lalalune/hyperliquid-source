"""Finish the remaining two array-hash callbacks and their rehash parent."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-thinlto-capacity-link/rebuild.py"))
V, K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    B[k] for k in ("V", "K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
LENGTHS = {124, 128, 1130}


def compare(args):
    p = S["Placement"](args.build)
    programs, facts, prior = B["prepare"](p, args, LENGTHS)
    seed = facts["seed"] = W["I"]["seed"](p)
    controls, compiled, predicted = set(), {}, {}
    for lane, units in sorted(programs.items()):
        for v, group, selected in B["members"](p, args, lane, units, facts, prior):
            obj, t, code, refs = group
            compiled[digest(code)] = group
            links = []
            for ref in refs:
                j, k, a, s = ref
                choices = []
                if j in selected:
                    f = selected[j]
                elif "GLOBAL_SEED_STORAGE" in s.name:
                    x, y = p.resolve(obj, s)
                    require(s.name == seed["static"] and y["st_size"] == 56 and
                            x.get_section(y["st_shndx"])["sh_type"] == "SHT_NOBITS", "seed object")
                    f = F["field"](ref, "seed", seed["slot"], seed["storage"])
                    choices = [p.imports["_rjem_malloc"]]
                else:
                    require(k == 4, "direct call")
                    x, y = p.resolve(obj, s)
                    raw = x.get_section(y["st_shndx"]).data()
                    choices = J["compatible"](p, raw, [(u, h, b, 4) for u, h, b, _ in fields(x, y)])
                    dst = min(choices, key=lambda q: abs(q-v))
                    f = F["field"](ref, "callee", dst, dict(compiler=digest(raw), size=len(raw), options=choices))
                    f["basis"] = "nearest"
                links.append(f)
                controls.update((v, j, q) for q in choices if q != f["destination"])
            shared = [f for f in links if "4core5array" in f["name"] and len(f["support"]["options"]) == 4]
            if shared:
                chosen, = shared
                trials = []
                for dst in chosen["support"]["options"]:
                    trial = bytearray(code)
                    for f in links:
                        q = dst if f == chosen else f["destination"]
                        struct.pack_into("<i", trial, f["offset"], q-v-f["offset"]+f["addend"])
                    trials.append(dict(dst=dst, sha256=digest(trial)))
                match, = [x["dst"] for x in trials if x["sha256"] == p.rows[v]["target_body_sha256"]]
                chosen["support"].update(nearest=chosen["destination"], trials=trials)
                controls.discard((v, chosen["offset"], match))
                controls.add((v, chosen["offset"], chosen["destination"]))
                chosen.update(destination=match, basis="whole-body trial")
                require(facts.setdefault("shared", [chosen["name"], match]) == [chosen["name"], match],
                        "parent and callback agree")
            predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, controls)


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
