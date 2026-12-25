"""Check Rust records and project two CGU intervals. No target text input."""
from pathlib import Path
import json
import re
import sys

assert __debug__
HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-009-i3910-constructor-order").resolve()
sys.path.insert(0, str(OLD))
from model import compiler_shapes, RPC, EVM, POINT

ROLES = RPC + EVM
CASES = {
    "result": ("shared", "reverse", "private", "v0", "shared-single", "private-single", "v0-single",
               "shared-bin", "private-bin", "rlib-bin", "private-rlib-bin", "private-v0-bin",
               "private-reverse-bin", "erased-bin", "writer-bin", "writer-erased-bin", "cut-bin"),
    "second": ("private-bin", "private-reverse-bin"),
    "clean": ("writer-bin", "writer-erased-bin"),
}
ERASED = ("result/erased-bin", "result/writer-erased-bin", "clean/writer-erased-bin")
SITES = ((39, "TXS", 0), (60, "NUMBERS", 0), (267, "BLOCKS", 1),
         (280, "NUMBERS", 1), (295, "TXS", 1), (308, "BLOCKS", 1))


def check(data):
    names, shapes, builds = (data[k] for k in ("names", "shapes", "builds"))
    assert set(builds) == {k+"/"+m for k, cases in CASES.items() for m in cases}
    assert len(names) == len(set(names))
    prior = json.loads((OLD/"proof.json").read_text())
    opened, released, group = compiler_shapes(prior)
    assert (shapes[0], shapes[3], shapes[1]) == (opened, released, group)
    # Keep the failed 139-byte destructor and every byte of its frame.
    assert len(shapes) == 4 and len(bytes.fromhex(shapes[2]["body"])) == 139
    for tag, row in builds.items():
        roots = row["roots"]
        erased = "erased" in tag
        cut = "cut" in tag
        want = set(ROLES[2:] if cut else ROLES)
        assert set(roots) == want | (set() if erased else {"GROUP"})
        for role, root in roots.items():
            label = names[root["label"]]
            assert re.search(r"\d+" + role + r"(?:17h[a-f0-9]+E)?(?:\.llvm\.\d+)?$", label)
            if role != "GROUP":
                assert root["sizes"][0] == 1056
        if "sections" not in row:
            continue
        units, sections = row["units"], row["sections"]
        symbol_to_pc = {}
        for role, root in roots.items():
            for slot, sym in enumerate(root["symbols"][:2]):
                assert sym not in symbol_to_pc
                symbol_to_pc[sym] = root["pointers"][slot]
                sec = sections[str(sym)]
                shape, back, fields = sec["object"]
                assert back >= 24 and len(fields) == len(shapes[shape]["fields"])
                assert 2*root["sizes"][slot] == len(shapes[shape]["body"])
                assert shape == (1 if role == "GROUP" else 0 if slot == 0 else 3 if "writer" in tag else 2)
                assert sym in units[sec["unit"]]["order"]
                if slot == 0 and role != "GROUP":
                    owner = "archive_index" if role in RPC else "state_tables"
                    assert owner in names[sym] and "db_hub5route" in names[sym]
                    assert root["root_object"] != sec["unit"]
        assert set(sections) == {str(s) for s in symbol_to_pc}
        assert len(set(symbol_to_pc.values())) == len(symbol_to_pc)
        assert len(units) == 4
        for unit in units.values():
            syms = unit["order"]
            assert [symbol_to_pc[s] for s in syms] == sorted(symbol_to_pc[s] for s in syms)
            if "ir" in unit:
                assert tuple(unit["ir"]) == ("no-opt", "thin-lto-after-import", "thin-lto-after-pm")
                assert all(s == syms for s in unit["ir"].values())
        for family in (RPC, EVM):
            selected = {roots[k]["symbols"][0] for k in family if k in roots}
            [(uid, u)] = [(k, u) for k, u in units.items() if set(u["order"]) == selected]
            assert "ir" in u
            if not cut and "v0" not in tag:
                # This is an observation, never a role assignment.
                assert [names[i] for i in u["order"]] == sorted(names[i] for i in u["order"])
        def field(role, kind, offset):
            sym = roots[role]["symbols"][kind]
            shape, _, refs = sections[str(sym)]["object"]
            ix = shapes[shape]["fields"].index([offset, 4, -4])
            return names[refs[ix]].removeprefix(".text.")
        for role in want:
            offsets = (85, 135) if "writer" in tag else (78, 121)
            assert field(role, 0, 1038) == field(role, 1, offsets[0]) == field(role, 1, offsets[1])
        if not cut:
            tree = row["tree"]
            assert len(set(tree.values())) == 4
            assert tree["TXS"] == tree["NUMBERS"] == tree["CONTRACTS"] != tree["BLOCKS"]
            assert field("TXS", 0, 1038) != field("NUMBERS", 0, 1038)
        if not erased:
            for offset, role, kind in SITES:
                expected = roots.get(role)
                if expected is not None:
                    assert field("GROUP", 0, offset) == names[expected["symbols"][kind]]
                    assert row["constructor"][str(offset)] == expected["pointers"][kind]
                elif not kind:
                    assert cut
                    witness = builds["result/erased-bin"]["roots"][role]
                    assert field("GROUP", 0, offset) == names[witness["symbols"][0]]
                    assert (row["constructor"][str(offset)] - roots["BLOCKS"]["pointers"][0] ==
                            witness["pointers"][0] - builds["result/erased-bin"]["roots"]["BLOCKS"]["pointers"][0])
    for key in ("writer-bin", "writer-erased-bin"):
        a, b = (builds[p+"/"+key] for p in ("result", "clean"))
        for k in ("roots", "units", "tree"):
            assert a[k] == b[k]
    for k in ("result", "second"):
        a, b = (builds[k+"/"+s] for s in ("private-bin", "private-reverse-bin"))
        for field in ("units", "roots", "tree", "constructor"):
            assert a[field] == b[field]
    for tag in ("result/private-bin", "result/private-reverse-bin", "result/writer-bin",
                "clean/writer-bin", *ERASED):
        assert all(builds[tag]["roots"][k]["symbols"][0] ==
                   builds[ERASED[0]]["roots"][k]["symbols"][0] for k in ROLES)
    return opened, released, group


def translate(roots, anchors, unordered):
    # Names label linked static references. Only two disjoint target calls
    # supply translations. No sorting or fitting of the two missing labels.
    def place(k, base):
        return anchors[base] + roots[k]["pointers"][0] - roots[base]["pointers"][0]
    others = {k: place(k, "ACCOUNTS") for k in EVM}
    pair = [place(k, "BLOCKS") for k in RPC[:2]]
    return dict(state=others, state_ok=all(others[k] == anchors[k] for k in EVM),
                pair=pair, archive_ok=len(set(pair)) == 2 and set(pair) == set(unordered))


def infer(rows, anchors, unordered):
    # Accept only prior-held erased witnesses. All qualifying translations
    # must agree. The separately moved tree is reported as a failed control.
    assert set(rows) == set(ERASED)
    results = {}
    for tag in ERASED:
        row = rows[tag]
        assert set(row) == {"roots", "units", "tree", "sections"} and set(row["roots"]) == set(ROLES)
        verdict = translate(row["roots"], anchors, unordered)
        assert verdict["state_ok"] and verdict["archive_ok"]
        results[tag] = verdict
    (agreed,) = {tuple(v["pair"]) for v in results.values()}
    return agreed


def alternatives(rows, anchors, unordered):
    return {tag: translate(r["roots"], anchors, unordered) for tag, r in rows.items() if "cut" not in tag}


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_text())
    check(data)
    print("PASS structural check, 21 links, 6 routers, 6 exact releases with local writer roots")
