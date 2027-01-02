"""Replay fourteen generated Observer cleanups and the two prior length failures."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
L = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-timing-growth-link/rebuild.py"))
G, Y, U, S, T, F, digest, read, require = (
    L[k] for k in ("G", "Y", "U", "S", "T", "F", "digest", "read", "require")
)
PROBE = "ec8fb8be624c2ddd52575897abfc2ddd052e433fa31030c7839daeb5c189b0ca"
TIMING = "6b6f8fd1d4231fed2462ce7e645c4da787cea7afa815f816668117172447e337"
SOURCES = {"build.sh": "f9550221b115e1ca8eaccba503a0876ce131bfad9365c8a99a6e51c72a84b293",
           "guardenv.rs": "dd15e85fd8105397bc411c3a983570ad4ebe019e3f589ac6d5118dcf443dd88f",
           "probe.rs": "172e6a8853995137a4e3620ad05c37a1215b9ff2c7a750c3e7dff25f7d71dac0"}


def foundation(args):
    path = args.prior / L["FOUNDATION"]
    require(all(digest((path / f).read_bytes()) == h for f, h in SOURCES.items()), "observer sources")
    db, src = [(path / f).read_bytes() for f in ("records.json", "rebuilt.hex")]
    require((digest(db), digest(src)) == L["FOUNDATION_STAMPS"] and
            json.loads(db)["target_sha256"] == S["TARGET"], "observer comparisons")
    return json.loads(db), bytes.fromhex(src.decode())


def load(p, build, variant):
    files = sorted((build / variant).glob("cleanup.cleanup*.o"))
    files += sorted(path for path in sorted((build / "standard").glob("driver.*rcgu.o"))
                    if path.name.split(".")[1].startswith(("core-", "alloc-", "std-")))
    p.symbols, _ = T["objects"](files)
    (obj, t), = [(x, y) for x, y in p.symbols.values() if "39drop_in_place$LT$guardenv..Observer" in y.name]
    print(variant, digest((build / variant / obj.filename).read_bytes()), obj.filename)
    return G["section"](p, obj, t)


def candidates(p, allocator):
    # The same registration slot and the same allocator are required in
    # both the external Option forms and the bare stream forms here.
    prior = L["stream_helpers"](p, allocator)
    registration, = {r["registration"] for r in prior.values()}
    layouts = {
        161: (44, [31, 98, 129], [12, 142]),
        163: (52, [39, 106, 149], [20, 119]),
        360: (161, [99, 128, 148, 228, 262, 302, 322], [26, 34, 51, 79, 283, 335]),
    }
    result = {}
    for n, (slot, frees, calls) in layouts.items():
        for q in sorted(p.by_length[n]):
            direct, indirect = p.inspect(q)[:2]
            slots = dict(indirect)
            if slots.get(slot) != registration:
                continue
            code = read(p.text, q, n)
            args = [i.op_str for i in p.md.disasm(code, q)]
            require(any("[rbx + 0x18]" in x for x in args) and
                    any("[rdi + 0x48]" in x or x == "rdi, 0x48" for x in args)
                    and [j for j, _ in direct] == calls and all(slots[j] == allocator for j in frees),
                    "stream call and drop layout")
            result[q] = dict(length=n, sha256=digest(code), registration=registration, allocator=allocator)
    require(len(result) == 18, "all compatible stream helpers")
    return prior, result


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    require(digest((PACKET / "cleanup.rs").read_bytes()) == PROBE, "probe")
    facts.update(probe=PROBE, sources_sha256=SOURCES, timing=TIMING, archive=L["FOUNDATION_STAMPS"])
    db, _ = foundation(args)
    earlier, old = load(p, args.build, "indirect")
    linked = G["peer"](p, "timing-growth", TIMING, lambda v, r: r["length"] == 144)
    require(old == sorted(linked) and all(r["unlinked_sha256"] == digest(earlier[2]) for r in linked.values()),
            "prior specialization")
    missing = {f["destination"] for r in db["records"] if r["method"] == "observer insertion"
               for f in r["bindings"] if f.get("external") and "guardenv..Observer" in f["symbol"]}
    require(missing == {0x4c331e0, 0x51c4410}, "open direct edges")
    group, hits = load(p, args.build, "direct")
    obj, t, code, refs = group
    require(len(hits) == 14 and missing.issubset(hits) and len(code) == 188 and len(earlier[2]) == 144,
            "all 188-byte matches")
    for q in sorted(missing):
        facts["prior_substitutions"].append(dict(va=q, prior_length=144, target_length=188, sha256=digest(earlier[2])))
    for v in hits:
        G["register"](p, v, group, facts, identifier=f"node115-observer-cleanup-{v:x}", dependency="rust-core")
    U["outside"](p)
    alloc, role, name = Y["options"](p, obj, refs[0], {})
    require(len(alloc) == 1 and name == "_rjem_sdallocx" and role == "import", "allocator")
    prior, helpers = candidates(p, alloc[0])
    facts.update(option_helpers=prior, helpers=helpers)
    controls, predicted = set(), {}
    for v in hits:
        dst = L["nearest"](v, helpers)
        links = []
        for ref in refs:
            j, k, a, s = ref
            if j in (108, 143, 170):
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require(k == 4 and "DailyLiner" in sec.name and "Option" not in sec.name and len(sec.data()) == 419,
                        "bare stream helper target")
                f = F["field"](ref, "callee", dst, dict(compiler=digest(sec.data()), length=len(sec.data()),
                                                        name=sec.name.rsplit("17h", 1)[0]))
                f["basis"] = "nearest compatible FDE"
                controls.update((v, j, q) for q in helpers if q != dst)
            else:
                choices, role, support = Y["options"](p, obj, ref, {})
                q, = choices
                f = F["field"](ref, role, q, support)
            links.append(f)
        predicted[v] = links, []
    return G["finish"](p, {digest(code): group}, predicted, facts, controls)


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
