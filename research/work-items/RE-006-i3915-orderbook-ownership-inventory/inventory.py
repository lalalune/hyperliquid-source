"""RE-006 #3915: which node #115 functions does the orderbook component own?

Reads the capture as data. Reuses the Capstone reference graph of
RE-001-node115-fde-component-ownership. Default mode recomputes everything and
compares it with the committed records; --write regenerates them.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-node115-fde-component-ownership"))
import ownership  # noqa: E402

READ = HERE / "read.tsv"
OLD = HERE.parent / "RE-006-node115-orderbook-mapped-inventory/inventory.tsv"
CORE = ("l1/src/book/", "l1/src/slab/")
EXCHANGE = "l1/src/exchange/impl_"
ACCESSOR = ("l1/src/books.rs", "l1/src/dex_registry/clearinghouses.rs", "l1/src/spot_meta.rs",
            "l1/src/dex_registry/perp_dex.rs", "l1/src/qtys/", "l1/src/perp_meta.rs", "l1/src/asset/pdi.rs")
COMPONENTS = json.loads((ROOT / "research/components.json").read_text())["components"]
COLUMNS = ["start", "end", "bytes", "class", "owner", "files", "callers", "sources"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_rows():
    """Rows settled by reading the function: start -> (lead owner, texts it must load, reason)."""
    out = {}
    with READ.open() as stream:
        for r in csv.DictReader(stream, delimiter="	", strict=True):
            out[int(r["start"], 16)] = (r["lead"], r["texts"].split("|"), r["reason"])
    return out


LOADED = {}


def loads(start, text):
    """True when the function at start references a .rodata address whose bytes begin with text."""
    return any(blob.startswith(text.encode()) for blob in LOADED.get(start, []))


def load():
    image, fdes, rows = ownership.graph(4)
    wanted = read_rows()
    loaded = {}
    extent = dict(fdes)
    starts = [s for s, _ in fdes]
    locations = image.locations()
    part = {p: ownership.component(p, COMPONENTS) for p in set(locations.values())}

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < fdes[i][1] else None

    files, callers, callees = {}, collections.defaultdict(set), collections.defaultdict(set)
    for start, branches, taken, refs, _ in rows:
        named = sorted({locations[r] for r in refs if r in locations and part[locations[r]]})
        if start in wanted:
            loaded[start] = [bytes(image.data[image.offset(r):image.offset(r) + 96]) for r in refs
                             if image.within(r, ".rodata")]
        if named:
            files[start] = named
        for target in branches | taken:
            callee = containing(target)
            if callee is not None and callee != start:
                callers[callee].add(start)
                callees[start].add(callee)
    pointed = {t for p, t in image.relative.items()
               if image.within(t, ".text") and not image.within(p, ".got")}
    reviewed = {}
    for w in ownership.load_registry(ROOT)["windows"]:
        if (w["target"] == "node115" and w.get("comparison_mode") != "extent-mismatch"
                and extent.get(w["start"]) == w["end"]):
            reviewed[w["start"]] = ("library" if w.get("dependency") else "first-party", w["component"])
    LOADED.update(loaded)
    for start, (_, texts, _) in wanted.items():
        for text in texts:
            if text.startswith("caller:"):  # a direct caller the reason relies on, checked against the call graph
                if int(text[7:], 16) not in callers.get(start, ()):
                    raise ValueError(f"read.tsv: {text[7:]} does not call {start:#x}")
            elif text.startswith("callee:"):  # a direct callee the reason relies on, checked against the call graph
                if int(text[7:], 16) not in callees.get(start, ()):
                    raise ValueError(f"read.tsv: {start:#x} does not call {text[7:]}")
            elif not loads(start, text):
                raise ValueError(f"read.tsv: {start:#x} does not load {text!r}")
    return extent, files, callers, callees, pointed, reviewed, wanted


def classify(files, calls_core, dispatch_only=False, caller_component=None, caller_file=None):
    """Owner named by a source file that reviewed windows show is not inlined elsewhere."""
    if any(f.startswith(CORE) for f in files):
        return "core-file", "orderbook"
    if any(f.startswith(EXCHANGE) for f in files):
        return "other-file", "exchange"
    others = sorted({ownership.component(f, COMPONENTS) for f in files if not f.startswith(ACCESSOR)})
    if others:
        return "other-file", "/".join(others)
    if dispatch_only:
        return "dispatch-callee", "elsewhere"
    if calls_core:
        return "calls-core", "orderbook"
    if caller_component:
        return "caller-component", "elsewhere"
    if caller_file:
        return "caller-file", "elsewhere"
    return ("accessor-file" if files else "no-file"), "unresolved"


def build(work, recorded=()):
    extent, files, callers, callees, pointed, reviewed, read = load()
    size = {s: e - s for s, e in extent.items()}
    mine = {s for s, r in reviewed.items() if r == ("first-party", "orderbook")}
    core = {s for s, f in files.items() if any(x.startswith(CORE) for x in f)}
    books = {s for s, f in files.items() if "l1/src/books.rs" in f}
    with OLD.open() as stream:
        old = {int(r["start_va"], 16) for r in csv.DictReader(stream, delimiter="\t", strict=True)}
    sources = {"registry": mine, "core-file": core, "books.rs": books, "old-inventory": old, "work-list": work}
    universe = set(recorded).union(*sources.values())
    if not universe <= set(extent):
        raise ValueError("address is not an FDE start")
    dispatch = {s for s, r in reviewed.items() if r == ("first-party", "action-dispatch")}

    def only_dispatch(s):
        near = callers[s] - {s}
        return bool(near) and near <= dispatch

    def one_caller_component(s):
        """The component when every caller is a reviewed first-party window of one non-orderbook component."""
        near = callers[s] - {s}
        owners = {reviewed.get(c) for c in near}
        if not near or s in pointed or None in owners or len(owners) != 1:
            return None
        kind, name = owners.pop()
        return name if kind == "first-party" and name != "orderbook" else None

    def file_component(s):
        """The one component named by the non-accessor first-party files of s, if no core file is named."""
        f = files.get(s, [])
        if any(x.startswith(CORE) for x in f):
            return None
        named = {ownership.component(x, COMPONENTS) for x in f if not x.startswith(ACCESSOR)}
        return named.pop() if len(named) == 1 else None

    def one_caller_file(s):
        """The component when every caller names first-party files of one non-orderbook component only."""
        near = callers[s] - {s}
        owners = {file_component(c) for c in near}
        if not near or s in pointed or None in owners or len(owners) != 1:
            return None
        name = owners.pop()
        return name if name != "orderbook" else None

    table = []
    for s in sorted(universe):
        if s in reviewed:
            kind, name = reviewed[s]
            kind = "reviewed-" + kind
        elif s in read:
            kind, name = "read-text", read[s][0]
        else:
            kind, name = classify(files.get(s, []), bool(callees[s] & core), only_dispatch(s),
                                  one_caller_component(s), one_caller_file(s))
        table.append([hex(s), hex(extent[s]), str(size[s]), kind, name, ",".join(files.get(s, [])) or "-",
                      str(len(callers[s])), ",".join(k for k, v in sources.items() if s in v)])

    classes = collections.defaultdict(lambda: [0, 0])
    for row in table:
        key = row[3] + ":" + row[4]
        classes[key][0] += 1
        classes[key][1] += int(row[2])
    purity = {}
    for s, (kind, name) in reviewed.items():
        for f in files.get(s, []):
            purity.setdefault(f, collections.Counter())[name if kind == "first-party" else "library"] += 1
    wanted = {f for row in table if not row[3].startswith("reviewed") for f in row[5].split(",")} - {"-"}
    seed = mine | core
    rule = collections.Counter()
    for s, (kind, name) in reviewed.items():
        near = callers[s] - {s}
        if near and near <= seed and s not in pointed:
            rule["library" if kind == "library" else "orderbook" if name == "orderbook" else "other first-party"] += 1
    direct = collections.Counter()
    for s, (kind, name) in reviewed.items():
        if s not in core and callees[s] & core:
            direct["library" if kind == "library" else name] += 1
    named = collections.Counter(orderbook=0)
    for s, (kind, name) in reviewed.items():
        f = files.get(s, [])
        others = {ownership.component(x, COMPONENTS) for x in f if not x.startswith(ACCESSOR + CORE)}
        if others and not any(x.startswith(CORE) for x in f):
            label = "library" if kind == "library" else name
            named["orderbook" if label == "orderbook" else "file component" if label in others else "other"] += 1
    callee = collections.Counter()
    for s, (kind, name) in reviewed.items():
        if s not in dispatch and only_dispatch(s):
            callee["library" if kind == "library" else name] += 1
    single = collections.Counter()
    for s, (kind, name) in reviewed.items():
        c = one_caller_component(s)
        if c:
            single["library" if kind == "library" else "orderbook" if name == "orderbook" else
                   "caller component" if name == c else "third component"] += 1
    by_file = collections.Counter(orderbook=0)
    for s, (kind, name) in reviewed.items():
        c = one_caller_file(s)
        if c and not one_caller_component(s):
            by_file["library" if kind == "library" else "orderbook" if name == "orderbook" else
                    "caller file component" if name == c else "third component"] += 1
    only_ob = collections.Counter()  # every reviewed first-party callee is orderbook (measured, not used to settle rows)
    for s, (kind, name) in reviewed.items():
        owners = {reviewed[c][1] for c in callees[s] if reviewed.get(c, ("library",))[0] == "first-party"}
        if owners == {"orderbook"} and s not in core:
            only_ob["library" if kind == "library" else name] += 1
    stale = [[hex(s), *reviewed[s]] for s in sorted(old) if s in reviewed and reviewed[s] != ("first-party", "orderbook")]
    records = {
        "target_sha256": ownership.SHA, "issue": 3915,
        "classes": {k: {"functions": v[0], "bytes": v[1]} for k, v in sorted(classes.items())},
        "universe": {"functions": len(table), "bytes": sum(int(r[2]) for r in table)},
        "reviewed_owner_by_file": {f: dict(sorted(purity.get(f, {}).items())) for f in sorted(wanted)},
        "all_callers_orderbook_rule": dict(sorted(rule.items())),
        "calls_core_file_rule": dict(sorted(direct.items())),
        "other_component_file_rule": dict(sorted(named.items())),
        "dispatch_callee_rule": dict(sorted(callee.items())),
        "caller_component_rule": dict(sorted(single.items())),
        "caller_file_rule": dict(sorted(by_file.items())),
        "orderbook_callee_rule": dict(sorted(only_ob.items())),
        "old_inventory": {"functions": len(old), "now_reviewed_elsewhere_or_library": stale,
                          "owned_windows_it_lacks": len(mine - old)},
        "total_function_windows": None,
    }
    return table, records


def check(table, live):
    """Extents, files and callers are fixed. Review state may change later and is counted."""
    if [r[0] for r in table] != [r[0] for r in live]:
        missing = {r[0] for r in table} - {r[0] for r in live}
        if missing:
            raise ValueError("inventory address lost: " + sorted(missing)[0])
    now = {r[0]: r for r in live}
    moved = 0
    for row in table:
        cur = now[row[0]]
        for i in (1, 2, 5, 6):
            if row[i] != cur[i]:
                raise ValueError("target data differs at " + row[0])
        if row[3:5] == cur[3:5]:
            continue
        late = {row[3], cur[3]} & {"dispatch-callee", "caller-component", "caller-file"}  # follows the review state of the callers
        if not late and not row[3].startswith("reviewed") and not cur[3].startswith("reviewed"):
            raise ValueError("classification differs at " + row[0])
        moved += 1
    return moved, len(live) - len(table)


def render(table):
    return "\n".join("\t".join(r) for r in [COLUMNS, *table]) + "\n"


def controls(table, live):
    rejected = 0
    # check() accepts a class change on a row the registry has reviewed since the snapshot, so the
    # classification controls use rows whose live class still equals the snapshot class.
    now = {r[0]: r for r in live}
    same = [r[3:5] == now[r[0]][3:5] for r in table]
    owned = next(i for i, r in enumerate(table) if r[3] == "core-file" and same[i])
    open_row = next(i for i, r in enumerate(table) if r[4] == "unresolved" and same[i])
    library = next(i for i, r in enumerate(table) if r[3] == "reviewed-library")
    cases = [(owned, 1, hex(int(table[owned][1], 16) + 1)), (owned, 5, "l1/src/books.rs"),
             (open_row, 4, "orderbook"), (owned, 4, "unresolved"), (library, 0, "0x1"), (open_row, 6, "99999")]
    for i, column, value in cases:
        bad = [list(r) for r in table]
        bad[i][column] = value
        try:
            check(bad, live)
        except ValueError:
            rejected += 1
    for start in sorted(read_rows()):
        rejected += not loads(start, "orderbook ") and not loads(start, read_rows()[start][1][0] + "\x00\x01")
        cases.append(start)
    if rejected != len(cases):
        raise ValueError(f"only {rejected} of {len(cases)} corruptions rejected")
    return rejected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", metavar="WORK_LIST", help="regenerate from a TSV whose first column is an address")
    args = parser.parse_args()
    tsv, rec = HERE / "inventory.tsv", HERE / "records.json"
    if args.write:
        work = set()
        for line in Path(args.write).read_text().splitlines():
            if line.startswith("0x"):
                work.add(int(line.split("\t")[0], 16))
        table, records = build(work)
        tsv.write_text(render(table))
        rec.write_text(json.dumps(records, indent=1) + "\n")
    table = [r for r in csv.reader(io.StringIO(tsv.read_text()), delimiter="\t", strict=True)][1:]
    work = {int(r[0], 16) for r in table if "work-list" in r[7].split(",")}
    live, _ = build(work, {int(r[0], 16) for r in table})
    records = json.loads(rec.read_text())
    moved, added = check(table, live)
    classes = collections.defaultdict(lambda: [0, 0])
    for r in table:
        classes[r[3] + ":" + r[4]][0] += 1
        classes[r[3] + ":" + r[4]][1] += int(r[2])
    if records["classes"] != {k: {"functions": v[0], "bytes": v[1]} for k, v in sorted(classes.items())}:
        raise ValueError("records.json classes do not match inventory.tsv")
    print("target", ownership.SHA)
    for k, v in records["classes"].items():
        print(f"{k:45}" + "{functions:6}{bytes:10}".format(**v))
    print("universe", records["universe"])
    print("all callers orderbook, reviewed owner:", records["all_callers_orderbook_rule"])
    print("calls a core-file function, reviewed owner:", records["calls_core_file_rule"])
    print("names a non-accessor file outside l1/src/book, reviewed owner:", records["other_component_file_rule"])
    print("all callers reviewed action-dispatch, reviewed owner:", records["dispatch_callee_rule"])
    print("all callers reviewed first-party of one other component, reviewed owner:", records["caller_component_rule"])
    print("all callers name files of one other component, reviewed owner:", records["caller_file_rule"])
    print("every reviewed first-party callee orderbook, reviewed owner:", records["orderbook_callee_rule"])
    print("old inventory:", records["old_inventory"]["functions"], "functions,",
          len(records["old_inventory"]["now_reviewed_elsewhere_or_library"]), "now reviewed as another owner or library,",
          records["old_inventory"]["owned_windows_it_lacks"], "owned windows missing from it")
    print("inventory.tsv", digest(tsv.read_bytes()))
    print(controls(table, live), "corruptions rejected; total_function_windows stays null")
    print(f"registry moved since the snapshot: {moved} rows changed review state, {added} rows added", file=sys.stderr)


if __name__ == "__main__":
    main()
