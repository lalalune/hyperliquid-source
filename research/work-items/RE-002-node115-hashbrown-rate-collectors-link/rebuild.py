"""Recover both unequal-length rate-limit collectors with their concrete row layouts."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-rwlock-growth-link/rebuild.py"))
Y, U, S, T, digest, read, require = (G[k] for k in ("Y", "U", "S", "T", "digest", "read", "require"))
RATE = "RE-012-node115-rate-buckets"
STAMPS = ("48dd3c58fb64d27da65e2ff9e60a6fd3d03a902a861598223fac63cd2d18ebf0",
          "44da5dba43f7d0fc5c8f4a7dbbd5e1fd95e271d620767c453f5c1e614213fb3e",
          "02221189230be393597a680b6be2cb3a9a73de0846dbc4711fdbef848a02511e")
RUST = "e2054e59e979d827b16262da79fcc41bf80914f0c40ce391daf846763d2639e7"
UNIT = "c7de78c6fdb4648fae885e3cf6caa48eaaa7891584af2542e3868dc388c9a0f8"
HASHES = "01961f45f9449717b7532f5e1cf04de40696ec97684544b5494f2c7b47c5c599"


def earlier(p, args, facts):
    rows, raw = Y["archive"](args, RATE, STAMPS, facts)
    for w in rows:
        v = w["start"]
        if v not in p.rows:
            continue
        src = p.reg[v]["source"]
        off, n = src["offset"], src["length"]
        require(w["end"] == p.frames[v] and w["target_body_sha256"] == p.reg[v]["target_body_sha256"]
                and n == w["source_size"] != p.frames[v]-v and src["body_sha256"] ==
                w["source_body_sha256"] == digest(raw[off:off+n]) and w["comparison"] is None, "preserve mismatch")
        facts["prior_substitutions"].append(dict(va=v, id=p.reg[v]["id"], source=src, target_length=p.frames[v]-v))
    require(len(facts["prior_substitutions"]) == 2, "two prior unequal lengths")


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    require(digest((PACKET / "collect_rows.rs").read_bytes()) == RUST, "collector source")
    facts.update(source_sha256=RUST, object_sha256=UNIT, hashes=HASHES, trials={}, anonymous={})
    Y["objects"](p, args.build, "collect_rows", "collect_rows")
    compiled, controls, predicted = {}, set(), {}
    for obj, t in p.symbols.values():
        if t["st_info"]["type"] != "STT_FUNC" or "9from_iter17h" not in t.name:
            continue
        require(digest((args.build / obj.filename).read_bytes()) == UNIT, "complete source CGU")
        group, hits = G["section"](p, obj, t)
        v, = hits
        G["register"](p, v, group, facts)
        compiled[digest(group[2])] = group
    require(set(p.rows) == {0x5b98500, 0x5b6e420}, "unique IP and 20-byte collectors")
    earlier(p, args, facts)
    hashes = G["peer"](p, "rate-hashes", HASHES, lambda v, row: row["length"] in (325, 404))
    shared = set()
    for v, row in sorted(p.rows.items()):
        group = compiled[row["source"]["body_sha256"]]
        predicted[v] = Y["trials"](p, v, [group], facts, controls)
        links = predicted[v][0]
        require(len(links) == 8 and len(facts["trials"][v]) == 35, "all allocation helpers")
        calls = [f for f in links if f["role"] == "callee"]
        key, again, reserve = [f["destination"] for f in calls]
        require(key == again and key in hashes and
                calls[0]["support"]["compiler"] == calls[1]["support"]["compiler"] == hashes[key]["unlinked_sha256"],
                "independent key hashes")
        require(p.frames[reserve]-reserve == 142 and digest(read(p.text, reserve, 142)) ==
                p.reg[reserve]["target_body_sha256"] == p.reg[reserve]["source"]["body_sha256"], "exact helper")
        shared.add(reserve)
    require(len(shared) == 1, "common raw vector reserve")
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
