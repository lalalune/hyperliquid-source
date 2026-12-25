"""Recompute the build of z_forks/hyper-fork and the TypeIds that six rows of node #115 compare. Static read, no Rust needed.

The hash and the dependency units come from RE-002-i11389-typeid-lockfile-graph and RE-002-i11389-typeid-http-stack.
"""
import json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
GRAPH, STACK = ITEMS / "RE-002-i11389-typeid-lockfile-graph", ITEMS / "RE-002-i11389-typeid-http-stack"
sys.path[:0] = [str(GRAPH), str(ITEMS / "RE-002-node115-cargo-metadata-oracle")]
import cargo_metadata as cargo, target_ids, typeid  # noqa: E402

FORK = dict(version="0.14.16", path="z_forks/hyper-fork",
            features="client default full h2 http1 http2 runtime server socket2 stream tcp".split(),
            deps="bytes futures-channel futures-core futures-util h2 http http-body httparse httpdate itoa pin-project-lite "
                 "socket2-04 tokio tower-service tracing want".split())
SOCKET2 = "socket2-04\tsocket2\t0.4.10\t\trel\tbuild\tbc\tlib\tsocket2\tlibc"
# a path dependency of a workspace that cargo 1.95.0 built (checked with cargo build -v): inn 1.2.3, hyper 0.14.16 with feature a
FIXTURE = [("inn", "1.2.3", [], "z_forks/in", [], "32918c1976b9585d"),
           ("hyper", "0.14.16", ["a"], "z_forks/hy", ["32918c1976b9585d"], "45281fbc548b8fb4")]


def path_metadata(name, version, features, path, deps):
    """`-C metadata` of a path dependency: cargo hashes the source kind and the path below the workspace root."""
    text = cargo.prefix(name, version, sorted(features), "rel", "build", "bc", "lib", name.replace("-", "_"))
    registry = b"\x02" + cargo._s(cargo.URL)
    assert text.count(registry) == 1
    text = text.replace(registry, b"\x01" + cargo._s(path)) + cargo._n(len(deps)) + b"".join(map(cargo._n, sorted(deps)))
    low, high = cargo.sip13_128(text)
    return f"{(low * 3 + high) & cargo.MASK:016x}"


def main():
    ok = True
    for name, version, features, path, deps, want in FIXTURE:
        ok &= path_metadata(name, version, features, path, [int(d, 16) for d in deps]) == want
    print("cargo fixture for path dependencies:", "equal" if ok else "DIFFERENT")
    lines = (GRAPH / "units.tsv").read_text().splitlines() + (STACK / "units.tsv").read_text().splitlines() + [SOCKET2]
    units = {k: int(v, 16) for k, v in cargo.evaluate(lines).items()}
    types = json.loads((HERE / "types.json").read_text())
    data, sections = target_ids.load()
    table = target_ids.constants(data, sections)

    def fork(**change):
        f = {**FORK, **change}
        return path_metadata("hyper", f["version"], f["features"], f["path"], [units[d] for d in f["deps"]])
    meta = {**{k: f"{v:016x}" for k, v in units.items()}, "hyper-fork": fork()}
    used = json.loads((HERE / "harness/metadata.json").read_text())
    ok &= used == {"axum-core 0.3.4": meta["axum-core"], "h2 0.3.26": meta["h2"], "http 0.2.12": meta["http"],
                   "hyper 0.14.16": meta["hyper-fork"], "hyper 0.14.29": meta["hyper"]}
    ids = {}
    for t in types:
        got = typeid.type_id(t["crate"], meta[t["unit"]], t).hex()
        ids[t["unit"], t["path"]] = got
        good = got == t["typeid"] and (got in table) == t["type_id_function"]
        ok &= good
        print(f"{t['unit']} {t['path']} metadata={meta[t['unit']]} typeid={got} type_id_functions={len(table.get(got, []))} equal={good}")

    # Control: every changed input of the fork build must lose all of its constants.
    mine = [t for t in types if t["unit"] == "hyper-fork" and t["type_id_function"]]
    changes = [dict(version=v) for v in ("0.14.15", "0.14.17")] + [dict(path="z_forks/hyper"), dict(path="hyper-fork")]
    changes += [dict(features=[x for x in FORK["features"] if x != f]) for f in FORK["features"]]
    changes += [dict(deps=[x for x in FORK["deps"] if x != d]) for d in FORK["deps"]]
    changes += [dict(deps=[{"socket2-04": "socket2-05"}.get(x, x) for x in FORK["deps"]])]
    bad = sum(typeid.type_id("hyper", fork(**c), t).hex() in table for c in changes for t in mine)
    ok &= not bad and len(mine) == 5
    print(f"control: {len(changes)} changed fork builds, constants still found={bad}")

    # The 64-bit immediates of each row are exactly the halves of the TypeIds that types.json names for it.
    address, offset, _ = sections[".text"]
    records = json.loads((HERE / "records.json").read_text())["models"]
    for m in records:
        start, end = int(m["address"], 16), int(m["end"], 16)
        body = data[offset + start - address:offset + end - address]
        want = [bytes.fromhex(t["typeid"]) for t in types if m["address"] in t["rows"]]
        halves = {h for w in want for h in (w[:8], w[8:])}
        found = all(h in body for h in halves) and bool(want)
        ok &= found
        print(f"row {m['address']} holds {', '.join(t['unit'] + ' ' + t['path'] for t in types if m['address'] in t['rows'])}: {found}")
    ok &= len(records) == 6
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
