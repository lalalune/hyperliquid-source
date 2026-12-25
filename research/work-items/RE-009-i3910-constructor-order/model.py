#!/usr/bin/env python3
"""Validate raw compiler records separately from the masked-ELF test."""
from hashlib import sha256
from pathlib import Path
import json
import sys

from variants import CASES, LABELS, generate

assert __debug__
HERE = Path(__file__).resolve().parent
POINT = HERE.parent / "RE-009-i3910-point-placement"
SHARD = HERE.parent / "RE-009-i3910-shard-placement"
POST = "thin-lto-after-pm"
RPC = LABELS[:3]
EVM = LABELS[3:]


def compiler_shapes(build):
    point = json.loads((POINT / "objects.json").read_text())
    router = json.loads((SHARD / "compiler.json").read_text())["route48"]
    release, group, opened, padded, direct, first = build["shapes"]
    for actual, prior in ((release, point["route8"]), (group, point["group"]), (opened, router)):
        for key in ("body", "cie", "lsda"):
            assert actual[key] == prior[key]
        assert actual["fde_head"] == prior["fde"][:8]
        assert actual["fde_tail"] == prior["fde"][16:]
        if prior is router:
            expected = [x[:3] for x in prior["fields"]]
        else:
            expected = [[i, t, a] for i, _, t, a in prior["fields"]]
        assert actual["fields"] == expected
    assert padded == dict(opened, fde_head="54000000", fde_tail=opened["fde_tail"]+"00000000")
    assert len(direct["body"])//2 == 1053 and len(first["body"])//2 == 147
    return opened, release, group


def sym_at(build, row, role, kind, off):
    post = row["ir"][POST]
    shape, _, names = row["sections"][post["ranks"][role][kind]]
    i = build["shapes"][shape]["fields"].index([off, 4, -4])
    return build["names"][names[i]]


def validate(build, quiet=False):
    compiler_shapes(build)
    names = build["names"]
    assert tuple(build["builds"]) == CASES
    assert len(names) == len(set(names))
    for c, row in build["builds"].items():
        assert row["source_sha256"] == sha256(generate(c).encode()).hexdigest()
        roots = row["linked_roots"]
        labels = RPC if c == "typed-rpc" else EVM if c == "typed-evm" else LABELS
        has_group = "GROUP" in roots
        merged = c.startswith("erased") and "separate" not in c
        assert has_group == ("TXS" in labels)
        assert set(roots) == set(labels) | ({"GROUP"} if has_group else set())
        assert tuple(row["ir"]) == ("no-opt", "thin-lto-after-import", POST)
        for stage, layout in row["ir"].items():
            defs = [names[i] for i in layout["definitions"]]
            assert len(defs) == len(labels)*2 + int(has_group) - 4*int(merged and stage == POST)
            assert defs == sorted(set(defs))
            ranks = layout["ranks"]
            assert set(ranks) == set(roots)
            assert set(range(len(defs))) == {k for ranks_for_role in ranks.values() for k in ranks_for_role}
        post = row["ir"][POST]
        assert len(row["sections"]) == len(defs)
        addresses = {}
        for role, indexes in post["ranks"].items():
            for kind, idx in enumerate(indexes):
                linked = roots[role][kind]
                assert addresses.setdefault(idx, linked) == linked
                shape, back, refs = row["sections"][idx]
                assert back >= 24 and len(refs) == len(build["shapes"][shape]["fields"])
                expected = (1,) if role == "GROUP" else ((5,) if c == "typed-first" else (0,)) if kind else (
                    (4,) if c == "typed-direct" else (2, 3) if c == "typed-rpc" else (2,))
                assert shape in expected
        assert [addresses[i] for i in range(len(defs))] == sorted(set(addresses.values()))
        if has_group:
            for off, role, kind in [(39, "TXS", 0), (60, "NUMBERS", 0), (267, "BLOCKS", 1),
                                    (280, "NUMBERS", 1), (295, "TXS", 1), (308, "BLOCKS", 1)]:
                assert sym_at(build, row, "GROUP", 0, off) == ".text." + defs[post["ranks"][role][kind]]
            assert (roots["TXS"][:2] == roots["NUMBERS"][:2]) == merged
        if c not in ("typed-direct", "typed-first"):
            trees, writers = row["tree_destinations"], row["writer_destinations"]
            assert set(trees) == set(writers) == set(labels) and len(set(writers.values())) == 1
            assert len(set(trees.values())) == {6: 4, 3: 2 if has_group else 3}[len(labels)]
            for role in labels:
                assert sym_at(build, row, role, 0, 1038) == sym_at(build, row, role, 1, 85)
                assert sym_at(build, row, role, 1, 85) == sym_at(build, row, role, 1, 135)
                assert sym_at(build, row, role, 1, 60) == sym_at(build, row, role, 1, 112)
            if has_group:
                assert trees["TXS"] == trees["NUMBERS"] != trees["BLOCKS"]
                separate_tree_symbols = sym_at(build, row, "TXS", 1, 85) != sym_at(build, row, "NUMBERS", 1, 85)
                assert separate_tree_symbols == c.startswith("typed")
        if not quiet:
            counts = "/".join(str(len(s["definitions"])) for s in row["ir"].values())
            print(f"{c:<20} {counts:<9} {order(row, 0):<22} {order(row, 1)}")
    for name in ("typed", "typed-v0", "erased", "erased-v0"):
        a, b = [build["builds"][c] for c in (name, name+"-reverse")]
        assert all(a[k] == b[k] for k in ("ir", "sections", "linked_roots", "tree_destinations"))
    typed, named = (build["builds"][c]["linked_roots"] for c in ("typed", "typed-name"))
    assert (typed["NUMBERS"][1] < typed["TXS"][1]) != (named["NUMBERS"][1] < named["TXS"][1])


def order(row, kind):
    roots = row["linked_roots"]
    by_addr = {}
    for role in LABELS:
        if role in roots:
            by_addr.setdefault(roots[role][kind], []).append(role[:2])
    return " ".join("=".join(by_addr[addr]) for addr in sorted(by_addr))


def matches(build, evidence):
    """One translation per family, never a permutation chosen by eye."""
    evm = evidence["labelled"]
    anchor = evm["BLOCKS"]
    result = {}
    infer = evidence["release_inference"]
    sources = {c: row["linked_roots"] for c, row in build["builds"].items()}
    # The two standalone builds have separate link bases. Each family
    # receives only its own disjoint anchor, just as in the combined case.
    sources["isolated"] = sources["typed-rpc"] | sources["typed-evm"]
    for c, roots in sources.items():
        if set(roots) != set(LABELS) | {"GROUP"}:
            continue
        predicted = [anchor + roots[k][0] - roots["BLOCKS"][0] for k in RPC[:2]]
        other = [evm["ACCOUNTS"] + roots[k][0] - roots["ACCOUNTS"][0] for k in EVM]
        release = [infer["blocks"] + roots[k][1] - roots["BLOCKS"][1] for k in RPC[:2]]
        result[c] = dict(archive=sorted(predicted) == evidence["unordered"],
                         evm=other == [evm[k] for k in EVM],
                         release=set(release) == {infer["numbers"], infer["txs"]},
                         shape=c not in ("typed-direct", "typed-first"))
    return result


if __name__ == "__main__":
    fresh = json.loads(Path(sys.argv[1]).read_text())
    validate(fresh)
    # Crate names depend on the scratch path. Retain all of them in the
    # capture and compare only path-independent invariants across builds.
    assert fresh["shapes"] == json.loads((HERE / "builds.json").read_text())["shapes"]
    print("PASS 16 compilations, constructor symbols, IR/object/link order, code, RELA and unwind shapes")
