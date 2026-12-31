"""RE-015 / #3909: text layout (function order) of the node #115 global_constants CGU.

Model (inferred from rustc mono-item ordering and the node bytes, see README):
the 40 node FDEs in 0x1772f80..0x1778ad7 form three contiguous segments, one per
rustc codegen unit, and inside each segment functions are laid out in ascending
order of their legacy-mangled symbol names (ties broken by the 17h<hash> suffix,
which is not comparable across builds and is therefore masked).

Offline check (default): re-reads the node binary, re-derives the 40 CGU FDE starts
and confirms that the committed harness symbols, placed at their node addresses,
are sorted inside each segment. It also confirms that the committed harness
addresses keep node relative order for every function except the recorded shared
instances.

--rebuild: builds harness/ with cargo +1.95.0 (fetching pinned crates first),
re-derives records.json and compares; --write stores the result.

Static comparison only: the captured node binary is read, never executed.
"""
from __future__ import annotations

import argparse, importlib.util, json, os, re, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DATA = ROOT / "research/work-items/RE-015-node115-constants-cgu-data-identity/verify.py"
_spec = importlib.util.spec_from_file_location("re015_order_data", DATA)
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)
V = D.V

SEGMENTS = [(0x1772F80, 0x1775DD0), (0x1775DD0, 0x1777FB0), (0x1777FB0, 0x1778AD7)]
SHARED = [0x1774BF0, 0x1774C60, 0x1774C80, 0x17785B0]


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def key(sym: str) -> str:
    return re.sub(r"17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$", "", sym)


def inversions(seq):
    return sum(1 for i in range(len(seq)) for j in range(i + 1, len(seq)) if seq[i] > seq[j])


def node_starts():
    node = V.Img(D.NODE)
    assert node.sha == V.NODE_SHA, "node #115 digest mismatch"
    return sorted(s for s in node.fdes if V.CGU[0] <= s < V.CGU[1])


def evaluate(rows):
    starts = node_starts()
    have = [int(r["node_va"], 16) for r in rows]
    assert have == sorted(set(have)) and set(have) <= set(starts), "rows are not node CGU FDE starts"
    seg_ok, seg_detail = 0, []
    for lo, hi in SEGMENTS:
        keys = [key(r["our_symbol"]) for r in rows if lo <= int(r["node_va"], 16) < hi]
        bad = [i for i in range(len(keys) - 1) if keys[i] > keys[i + 1]]
        seg_ok += not bad
        seg_detail.append(dict(start=hex(lo), end=hex(hi), functions=len(keys), descents=len(bad)))
    ours = [int(r["our_va"], 16) for r in rows]
    own = [int(r["our_va"], 16) for r in rows if int(r["node_va"], 16) not in SHARED]
    return dict(cgu_fdes=len(starts), cgu_fdes_paired=len(rows), segments=seg_detail, segments_sorted="%d/%d" % (seg_ok, len(SEGMENTS)),
                inversions_all=inversions(ours), shared_unplaced=len(rows) - len(own),
                inversions_excluding_shared=inversions(own), own_in_node_order="%d/%d" % (
                    len(own) if inversions(own) == 0 and len(rows) == len(starts) else 0, len(starts) - len(SHARED)))


def positional(app: Path, rows) -> dict:
    """Compare the harness FDEs between the images of the first and last node CGU FDE, in address order."""
    node, ours = V.Img(D.NODE), V.Img(app)
    starts = node_starts()
    by = dict((int(r["node_va"], 16), int(r["our_va"], 16)) for r in rows)
    if starts[0] not in by or starts[-1] not in by:
        return dict(our_region=None, harness_fdes_in_region=0, positional_equal="0/%d" % len(starts),
                    intra_cgu_refs_consistent="0/0", rows=[])
    lo, hi = by[starts[0]], by[starts[-1]]
    region = sorted(x for x in ours.fdes if lo <= x <= hi)
    pmap = dict(zip(region, starts))
    out, equal, refs, consistent = [], 0, 0, 0
    for o, n in zip(region, starts):
        c = V.compare(node.read(n, node.fdes[n] - n), n, ours.read(o, ours.fdes[o] - o), o)
        equal += c is not None
        for _, d, nd in (c or dict(pairs=[]))["pairs"]:
            if d in pmap:
                refs += 1
                consistent += pmap[d] == nd
        out.append(dict(node_va=hex(n), our_va=hex(o), size=node.fdes[n] - n, equal=c is not None))
    pad = padeq = rel = 0
    for (o, n), (o2, n2) in zip(zip(region, starts), zip(region[1:], starts[1:])):
        rel += (n2 - starts[0]) == (o2 - region[0])
        ne, oe = node.fdes[n], ours.fdes[o]
        x, y = node.read(ne, n2 - ne), ours.read(oe, o2 - oe)
        pad += len(x)
        padeq += x == y
    return dict(our_region=[hex(lo), hex(hi)], harness_fdes_in_region=len(region),
                relative_offsets_equal="%d/%d" % (rel + 1, len(starts)), padding_gaps_equal="%d/%d" % (padeq, len(starts) - 1),
                padding_bytes=pad,
                positional_equal="%d/%d" % (equal, len(starts)),
                intra_cgu_refs_consistent="%d/%d" % (consistent, refs), rows=out)


def check_positional(pos) -> dict:
    node = V.Img(D.NODE)
    starts = node_starts()
    rows = pos["rows"]
    assert [int(r["node_va"], 16) for r in rows] == starts, "positional rows are not the node CGU FDEs"
    assert all(r["size"] == node.fdes[int(r["node_va"], 16)] - int(r["node_va"], 16) for r in rows), "size"
    ova = [int(r["our_va"], 16) for r in rows]
    assert ova == sorted(set(ova)) and pos["harness_fdes_in_region"] == len(rows), "harness region order"
    assert [hex(ova[0]), hex(ova[-1])] == pos["our_region"], "region bounds"
    eq = sum(1 for r in rows if r["equal"])
    assert pos["positional_equal"] == "%d/%d" % (eq, len(starts)), "positional count"
    rel = sum(1 for r in rows if int(r["node_va"], 16) - starts[0] == int(r["our_va"], 16) - ova[0])
    assert pos["relative_offsets_equal"] == "%d/%d" % (rel, len(starts)), "relative offsets"
    gaps = [node.read(node.fdes[a], b - node.fdes[a]) for a, b in zip(starts, starts[1:])]
    assert sum(len(g) for g in gaps) == pos["padding_bytes"], "padding byte count"
    assert all(set(g) <= set(b"\xcc") for g in gaps), "node padding is not int3 fill"
    return dict(positional_equal=pos["positional_equal"], intra_cgu_refs_consistent=pos["intra_cgu_refs_consistent"],
                relative_offsets_equal=pos["relative_offsets_equal"], padding_gaps_equal=pos["padding_gaps_equal"],
                padding_bytes=pos["padding_bytes"])


def check_committed(rec=None):
    rec = rec or json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    res = evaluate(rec["rows"])
    assert res == rec["summary"], "summary differs from re-derivation"
    res = dict(res, **check_positional(rec["positional"]))
    return res


def build(src: Path, out: Path) -> Path:
    subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "-q", "--manifest-path", str(src / "Cargo.toml")], check=True)
    return D.build(src, out)


def analyse(app: Path) -> dict:
    drec, _ = D.analyse(app)
    s = drec["summary"]
    rec, _ = V.analyse(app)
    rows = sorted((dict(node_va=r["node_va"], our_va=r["our_va"], our_symbol=r.get("our_symbol", "?"))
                   for r in rec["records"] if r.get("our_va") and V.CGU[0] <= int(r["node_va"], 16) < V.CGU[1]),
                  key=lambda r: int(r["node_va"], 16))
    return dict(schema_version=1, issue=3909, target_sha256=V.NODE_SHA, app_sha256=V.Img(app).sha,
                identity=dict(cgu_fdes_relocation_qualified=s["cgu_fdes_relocation_qualified"],
                              code_one_to_one=s["code_one_to_one"], data_bytes=s["data_bytes"],
                              data_mismatches=s["data_mismatches"],
                              location_records_node_path_differs=s["location_records_node_path_differs"]),
                rows=rows, summary=evaluate(rows), positional=positional(app, rows))


def siblings(app: Path) -> dict:
    """Re-derive the unwind and reference-census summaries on this build and compare with their committed ones."""
    out = dict()
    for name, rel in (("unwind", "RE-015-node115-constants-cgu-unwind-identity"),
                      ("census", "RE-015-node115-constants-cgu-reference-census")):
        path = ROOT / "research/work-items" / rel / "verify.py"
        spec = importlib.util.spec_from_file_location("re015_sib_" + name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rec, blob = mod.analyse(app)
        if name == "unwind":
            new = rec["summary"]
            old = json.loads((path.parent / "records.json").read_text())["summary"]
        else:
            new, old = mod.check_committed(rec, blob), mod.check_committed()
        diff = sorted(k for k in set(new) | set(old) if new.get(k) != old.get(k))
        out[name] = dict(keys=len(old), differing_keys=diff)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--app", type=Path, help="analyse an already built harness binary")
    ap.add_argument("--src", type=Path, help="build this harness tree instead of harness/")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--summary-only", action="store_true")
    ap.add_argument("--siblings", type=Path, help="re-run the unwind and census analyses on this built harness binary")
    a = ap.parse_args()
    if a.siblings:
        res = siblings(a.siblings)
        print(json.dumps(res, indent=1))
        assert not any(v["differing_keys"] for v in res.values()), "sibling summary differs"
        return
    if a.rebuild or a.app:
        app = a.app or build((a.src or HERE / "harness").resolve(), ROOT / "work/re015-cgu-order")
        rec = analyse(app)
        js = json.dumps(rec, indent=1) + "\n"
        if a.write:
            (HERE / "records.json").write_text(js)
        elif not a.summary_only:
            assert (HERE / "records.json").read_text() == js, "records.json differs from rebuild"
        pos = dict((k, v) for k, v in rec["positional"].items() if k != "rows")
        print(json.dumps(dict(identity=rec["identity"], **rec["summary"], positional=pos), indent=1))
        return
    print(json.dumps(check_committed(), indent=1))


if __name__ == "__main__":
    main()
