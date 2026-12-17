"""Place the five BuildHasher methods in the rate-table neighborhood."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-rwlock-growth-link/rebuild.py"))
Y, U, J, S, T, F, digest, fields, read, require = (
    G[k] for k in ("Y", "U", "J", "S", "T", "F", "digest", "fields", "read", "require")
)
CENSUS = {
    2: "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    3: "b9807f834400a7801500bced0129b341b8973e7feb388a674678b7d5e28f0f63",
    4: "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
    13: "efe4db24f7e37ddce9fd75f49ab721e573148c01dec48187befdeec626aacfb5",
}
CGUS = {
    2: "7543e409ba812fae10ce2324979a2c2425701dd53db4794327aa11b2fc053e4a",
    3: "a6ba57423973e0ff12ea979de81dcbc2a5945858d46dcdfe1a7bc82ed7fa1f26",
    4: "d74f595594c664008a50f7fba5239c4d177781f46ba4a3af4c486b8f26728084",
    13: "747b4cd080337ac2451ec7041b993f0629cc4ab157834d6dcc641414beac0c60",
}
FOLD = "38e7f25b62b6586c11dc63c58a7d209de0812f963a483174a542b897d5bcfcb3"
FOLD_OBJ = "thinlto_sv2-1f48a23967b8faa4.foldhash-fee8f19b511af47e.foldhash.903e36ca517d9bb7-cgu.0.rcgu.o.rcgu.o"
MONO = "hl_w13_mono_bin-8adb7c7e0a4f195f.hl_w13_mono_lib-1c4a23686ef59856.hl_w13_mono_lib.2799f2e81907f3d0-cgu.12.rcgu.o.rcgu.o"
EARLIER = "RE-002-i3929-sysroot-peer-relocations"
PLACED = "726a67be4bd60ad5f189a067fea384d4afcb0c18f06b0328f5a7bff3e14311e3"
DETAIL = "a28d8e8225c223c0c84f83a40906ad17836644bc1e657a8603c4d4689a9efda0"


def verify_prior(p, args, facts, compiled):
    path = args.prior / EARLIER
    placed, report = (path / "placed.bin").read_bytes(), (path / "comparison.json").read_bytes()
    require((digest(placed), digest(report)) == (PLACED, DETAIL) and
            json.loads(report)["target_sha256"] == S["TARGET"], "peer placement")
    prior = {r["start"]: r for r in json.loads(report)["records"] if r["start"] in p.rows}
    for v, row in p.rows.items():
        previous = p.reg[v]["source"]
        key = row["source"]["body_sha256"]
        if key == previous["body_sha256"]:
            require(v not in prior, "no intermediate member")
            continue
        before = prior[v]
        _, _, raw, refs = compiled[key]
        off, n = before["source_offset"], len(raw)
        require(before["id"] == row["id"] and off == previous["offset"] and n == previous["length"]
                and before["unlinked_sha256"] == key and before["target_body_sha256"] == row["target_body_sha256"],
                "same member")
        trial, stage = bytearray(raw), bytearray(raw)
        outstanding = {f["offset"] for f in before["relocations"]}
        for (j, k, a, _), q in zip(refs, before["destinations"], strict=True):
            struct.pack_into("<i", trial, j, q-v-j+a)
            if j not in outstanding:
                stage[j:j+4] = trial[j:j+4]
        native = read(p.text, v, n)
        require(stage == placed[off:off+n] and digest(stage) == previous["body_sha256"] ==
                before["source_body_sha256"] and digest(trial) == before["trial_sha256"] and
                sum(x == y for x, y in zip(stage, native)) == before["raw_equal_bytes"], "reproduce prior")
        facts["prior_substitutions"].append(before)
    require(len(prior) == len(facts["prior_substitutions"]) == 2, "two earlier placements")


def load_group(p, args, facts, wave, row, archive):
    v = row["start"]
    name = row["source_symbol"] if wave == 13 else row["symbol"]
    file = args.wave13 / MONO if wave == 13 else args.build / row["cgu"]
    paths = [file]
    require(digest(file.read_bytes()) == CGUS[wave], "whole source object")
    if wave == 2:
        paths.append(args.build / FOLD_OBJ)
        require(digest(paths[-1].read_bytes()) == FOLD, "seed storage object")
    p.symbols, _ = T["objects"](paths)
    (obj, t), = [(o, m) for n, (o, m) in p.symbols.items()
                 if T["report_name"](n) == name and m["st_info"]["type"] == "STT_FUNC"]
    group, hits = G["section"](p, obj, t)
    raw, refs = group[2:]
    off = row["source_body_offset"] if wave == 13 else row["source_offset"]
    source = p.reg[v].get("prior_candidate", p.reg[v])["source"]
    require(v in hits and row["end"] == p.frames[v] and row["target_body_sha256"] == p.reg[v]["target_body_sha256"]
            and off == source["offset"] and raw == archive[off:off+len(raw)] and
            digest(raw) == row["source_body_sha256"] == source["body_sha256"], "compiler and census")
    require([(u["offset"], u.get("kind", u.get("type")), u["addend"], u["width"]) for u in row["relocations"]]
            == [(j, k, a, 4) for j, k, a, s in refs], "all fields")
    G["register"](p, v, group, facts)
    facts["sources"][v].update(wave=wave, candidates=hits)
    return group


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    facts.update(census=CENSUS, objects=CGUS, seed_object=FOLD, prior=[DETAIL, PLACED])
    compiled, controls, predicted, markers = {}, set(), {}, {}
    seed = facts["seed"] = Y["W"]["I"]["seed"](p)
    for wave, sha in CENSUS.items():
        name = "wave13-monomorph" if wave == 13 else f"thinlto-wave{wave}"
        packet = PACKET.parent / f"RE-002-node115-{name}-census"
        census, archive = (packet / "census.json").read_bytes(), (packet / "bodies.bin").read_bytes()
        require(digest(census) == sha, "published census")
        for row in json.loads(census)["windows" if wave == 13 else "records"]:
            v = row["start"]
            if v not in {0x4e52640, 0x4e527a0, 0x4e52940, 0x4e52a90, 0x4e52b00}:
                continue
            group = load_group(p, args, facts, wave, row, archive)
            obj, t, code, refs = compiled[digest(group[2])] = group
            links = []
            for ref in refs:
                j, k, a, s = ref
                if s.name == seed["static"]:
                    x, y = p.resolve(obj, s)
                    require(k == 9 and y["st_size"] == 56 and x.get_section(y["st_shndx"])["sh_type"] == "SHT_NOBITS"
                            and x.filename == FOLD_OBJ, "storage layout")
                    f = F["field"](ref, "seed", seed["slot"], seed["storage"])
                    f["basis"] = "outside"
                    opts = [p.imports["_rjem_malloc"]]
                else:
                    opts, role, support = Y["options"](p, obj, ref, {})
                    if role == "callee":
                        q = min(opts, key=lambda z: abs(v-z))
                        n = support["size"]
                        require(len(opts) == {127: 4, 471: 16}[n] and markers.setdefault(n, q) == q and
                                p.frames[q] == q+n and digest(read(p.text, q, n)) == p.reg[q]["target_body_sha256"]
                                == p.reg[q]["source"]["body_sha256"], "closest exact callee")
                        f = F["field"](ref, role, q, support)
                        f["basis"] = "nearest"
                    else:
                        q, = opts
                        require(role == "vector", "aligned SipHash vector")
                        f = F["field"](ref, role, q, support)
                controls.update((v, j, q) for q in opts if q != f["destination"])
                links.append(f)
            predicted[v] = links, []
    require(len(p.rows) == 5 and set(markers) == {127, 471} and set(markers.values()).isdisjoint(p.rows)
            and not any(w["va"] in p.rows for w in seed["witnesses"]), "disjoint witnesses")
    facts["callees"] = markers
    verify_prior(p, args, facts, compiled)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("wave13", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
