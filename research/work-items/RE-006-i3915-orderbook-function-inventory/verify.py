"""Check the closed order book function list against node #115 without the byte-window registry.

1. Every row of inventory.tsv and others.tsv is a complete .text FDE; no function is in both.
2. B rows name a file under l1/src/book/ or call a function that does. C rows have no Location and only counted callers.
3. Every basis token of groups.py holds for every start of its group.
4. A row of others.tsv marked `no-relation` has no counted caller and no counted callee.
5. summary.json equals a recount. Five altered inputs must be rejected.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import inventory as inv  # noqa: E402


def rows_of(name):
    with (PACKET / name).open() as stream:
        return {int(r["start_va"], 16): (int(r["end_va"], 16), r["set"], r["note"]) for r in csv.DictReader(stream, delimiter="\t")}


def token_holds(F, callers, callees, va, token):
    kind, value = token.split(":", 1)
    if kind == "loc":
        return value in inv.files(F, va)
    if kind == "text":
        return any(F.image.inside(".rodata", to, 24) and value.encode() in F.image.read(".rodata", to, 24)
                   for _, _, to in F.by[va][5])
    near = {int(x, 16) for x in value.split("/")}
    if kind == "caller":
        return bool(callers[va] & near)
    if kind == "callee":
        return bool(callees[va] & near)
    if kind == "all-callers":
        return bool(callers[va]) and callers[va] <= near
    raise ValueError(token)


def check(F, callers, callees, mine, rest, groups):
    bad = []
    if set(mine) & set(rest):
        bad.append("function in both tables")
    for va, (end, kind, note) in list(mine.items()) + list(rest.items()):
        if va not in F.by or F.by[va][1] != end:
            bad.append(f"extent {va:#x}")
            continue
        if kind == "B" and not (inv.core(F, va) or any(inv.core(F, c) for c in callees[va])):
            bad.append(f"B {va:#x}")
        if kind == "C" and (F.locations[va] or not callers[va] or not callers[va] <= set(mine)):
            bad.append(f"C {va:#x}")
        if kind == "-" and note.startswith("no-relation") and (callers[va] & set(mine) or callees[va] & set(mine)):
            bad.append(f"relation {va:#x}")
    for va, (owner, basis, _) in groups.items():
        if va not in F.by:
            bad.append(f"group start {va:#x}")
            continue
        for token in basis:
            if not token_holds(F, callers, callees, va, token):
                bad.append(f"basis {va:#x} {token}")
    return bad


def main():
    F, callers, callees = inv.graph()
    mine, rest, groups = rows_of("inventory.tsv"), rows_of("others.tsv"), inv.read_groups()
    bad = check(F, callers, callees, mine, rest, groups)
    summary = json.loads((PACKET / "summary.json").read_text())
    total = {"functions": len(mine), "bytes": sum(e - va for va, (e, _, _) in mine.items())}
    if {k: summary["total_function_windows"][k] for k in total} != total:
        bad.append("summary total")
    if len(rest) + sum(k != "A" for _, k, _ in mine.values()) != summary["without_equal_window"]:
        bad.append("summary rest")
    b = next(va for va, r in mine.items() if r[1] == "B")
    c = next(va for va, r in mine.items() if r[1] == "C")
    a = next(va for va, r in mine.items() if r[1] == "A" and callees[va] and not inv.core(F, va)
             and not any(inv.core(F, x) for x in callees[va]))
    g = next(iter(groups))
    controls = {
        "shifted extent": check(F, callers, callees, {**mine, b: (mine[b][0] + 1, "B", "")}, rest, groups),
        "unrelated function as B": check(F, callers, callees, {**mine, a: (mine[a][0], "B", "")}, rest, groups),
        "caller of a C row removed": check(F, callers, callees, {k: v for k, v in mine.items() if k not in callers[c]}, rest, groups),
        "wrong basis": check(F, callers, callees, mine, rest, {**groups, g: ("orderbook", ["callee:0x15f2000"], "")}),
        "counted function called unrelated": check(F, callers, callees, mine, {**rest, a: (mine[a][0], "-", "no-relation:")}, groups),
    }
    print(json.dumps({"counted": total, "sets": collections.Counter(k for _, k, _ in mine.values()), "others": len(rest),
                      "read groups": len(groups), "failures": bad[:20],
                      "controls rejected": {k: bool(v) for k, v in controls.items()}}, indent=1))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
