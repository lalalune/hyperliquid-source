#!/usr/bin/env python3
"""Recompute results.json and padding.json from the pinned #115 binary and check the claims.

    python3 verify.py [ROOT=UNITS ...]

With build roots (build.sh) it also recomputes their rows of builds.json and padding.json.
Needs capstone and numpy. Nothing is executed. About 40 s."""
import contextlib
import hashlib
import io
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import order as R  # noqa: E402
import padding as P  # noqa: E402


def require(ok, what):
    if not ok:
        raise SystemExit("FAILED: " + what)


def quiet(f):
    with contextlib.redirect_stdout(io.StringIO()):
        return json.loads(json.dumps(f([])))


def main(argv):
    b = R.O.C.load()
    raw, res = (json.loads((HERE / n).read_text()) for n in ("builds.json", "results.json"))
    require(quiet(R.main) == res, "results.json differs from the binary")
    have = R.node(b)
    for c, pairs in (("tokio", 147), ("chrono", 89)):
        rows = res[c]["builds"]
        x = rows["16"]
        require(res[c]["verdict"] == "units 16 supported" and (x["pairs"], x["misplaced"]) == (pairs, 0), c)
        rest = {u: r["misplaced"] for u, r in rows.items() if u != "16"}
        k = min(rest, key=rest.get)
        print(f"{c}: 16 units {pairs} pairs, 0 misplaced; best other build {k} units, {rest[k]} of {rows[k]['pairs']}")
        q = [p for _, p in R.pairs(have[c], raw["16"]["bodies"][c])]
        swaps = [R.misplaced(q[:i] + [q[i + 1], q[i]] + q[i + 2:]) for i in range(len(q) - 1) if q[i] != q[i + 1]]
        require(set(swaps) == {1}, c + ": every swap of two neighbours is seen")
        moved = [R.misplaced([(15 - u if u in (n, 15 - n) else u, s) for u, s in q]) for n in range(8)]
        require(min(moved) > 0, c + ": exchanging two units is seen")
        r = random.Random(2)
        print(f"   controls: {len(swaps)} neighbour swaps each give 1; two units exchanged {min(moved)} to {max(moved)}; "
              f"shuffled {min(R.misplaced(r.sample(q, len(q))) for _ in range(200))} or more")
    require(max(r["own_misplaced"] / r["own_functions"] for x in res.values() for r in x["builds"].values()) < .01,
            "functions of the builds follow (unit, name)")

    pad = json.loads((HERE / "padding.json").read_text())
    now = quiet(P.main)
    require(now == pad, "padding.json differs from the binary")
    n = {k: sum(x[k] for x in pad["builds"].values()) for k in pad["builds"]["16"]}
    require(n["marks_not_on_last_fde"] == n["personality_after_mark"] == 0 and n["plain_before_personality"] == n["objects"],
            "record order of the objects")
    require(n["mark_on_last_function"] < n["marked"], "marks before the last function exist")
    print("objects of four builds:", n)
    rows = pad["node"]["rows"]
    require(all(r["unit_before"] < r["unit_from_border"] for r in rows), "a unit ends at every corrected mark")
    old = [r["mark"] for r in rows if r["unit_before"] == r["next_pair"]]
    require(old == ["0x5ce09a0", "0x161ffc0"], "marks inside a unit")
    s = pad["object_order_starts"]
    print(f"#115 marks in tokio and chrono: {len(rows)} of {len(rows)} end a unit after the correction, "
          f"{len(rows) - len(old)} before (not {', '.join(old)})")
    print(f"object-order starts at a corrected mark: {s['agree']} of {len(s['rows'])} (uncorrected {s['agree_uncorrected']}), "
          f"by chance {s['expected_by_chance']}")
    require((s["agree"], s["agree_uncorrected"], len(s["rows"])) == (30, 17, 33) and s["expected_by_chance"] < 2, "starts")

    var = json.loads((HERE / "variants.json").read_text())
    ref = {c: res[c]["builds"]["16"] for c in ("tokio", "chrono")}
    fits = {n for n, x in var.items() if all(x[c][1] == 0 and x[c][0] >= ref[c]["pairs"] for c in ref)}
    require(fits == {"debug-1", "debug-line-tables-only", "metadata-m1", "metadata-m2", "metadata-m3"}, "fitting variants")
    require(var["opt-level-2"]["tokio"] == [71, 0], "opt-level 2")
    require(min(x["tokio"][1] / x["tokio"][0] for n, x in var.items() if n not in fits | {"opt-level-2"}) > .6, "misfits")
    print("other settings that fit tokio and chrono:", ", ".join(sorted(fits)))

    for r, u in (a.rsplit("=", 1) for a in argv):
        if not Path(r, "release/dep_units").is_file():
            raise SystemExit(f"no build at {r}; make it with build.sh")
        got, own = R.read_build(r)
        keep = {c: {h: v for h, v in m.items() if h in set(have[c].values())} for c, m in got.items()}
        require(json.loads(json.dumps(own)) == raw[u]["own"] and json.loads(json.dumps(keep)) == raw[u]["bodies"], f"builds.json row {u}")
        if u in pad["builds"]:
            require(P.read_root(r) == pad["builds"][u], f"padding.json row {u}")
        print(f"rebuilt {u} units: same record")

    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'build.sh', 'builds.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/chrono/Cargo.toml', 'harness/iana-time-zone/Cargo.toml', 'harness/iana-time-zone/src/lib.rs', 'harness/rust_decimal/Cargo.toml', 'harness/rust_decimal/build.rs', 'harness/src/main.rs', 'offline.log', 'order.py', 'padding.json', 'padding.py', 'results.json', 'sources.py', 'variants.json', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        d, name = line.split(maxsplit=1)
        require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == d, "manifest " + name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
