#!/usr/bin/env python3
"""Are the 7,085 functions allocated to vendored crates in node #115 dependency code? On what evidence?

Static analysis only; the target is read as data and never run. The 2026-12-17 work allocation picked these
functions by address proximity, which proves nothing about ownership. Each gets the first rule that applies:

  registered      a registered window has this exact extent; the owner is the one recorded there
  fp-location     it references a panic Location in first-party source, forks of upstream crates excluded
  map-reader      it loads the text of the first-party base map visitor
  shape           registered windows with the same instructions, immediates masked, are all on one side
  location-set    registered windows that reference exactly the same Location records (file, line and column)
                  are all on one side
  crate           it references only library Locations, and at least 98 percent of 10 or more registered windows
                  with the same library crates are dependency code
  neighbour       all registered functions next to it in a pointer table, or all that take its address, are
                  dependency code
  undecided       none of these

A side is dependency or first-party. Bodies with the same exact shape never vote for each other in the hold-out.
The default run rechecks what comes from the target alone. Verdicts are a snapshot of the growing registry.
"""
import argparse, collections, importlib.util, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_SPEC = importlib.util.spec_from_file_location(
    "foundation_owner_evidence", ROOT / "research/work-items/RE-001-node115-foundation-owner-evidence/inventory.py")
base = sys.modules[_SPEC.name] = importlib.util.module_from_spec(_SPEC)  # the worker pool looks it up by name
_SPEC.loader.exec_module(base)
ownership = base.ownership
COLUMNS = ("start_va", "end_va", "rule", "side", "kind", "crates", "shape")
RULES = ("fp-location", "map-reader", "shape", "location-set", "crate", "each-crate", "neighbour")
GENERIC = {"serde_json", "rmp-serde", "serde_core", "serde", "std"}  # instantiated over first-party types


def first_party(fact):
    """A panic Location in first-party source. The forks of upstream crates do not count."""
    return bool(fact["owners"]) and not all(x.startswith("z_forks/") for x in fact["why"].split())


def crates(fact):
    """Library crates of the panic Locations, the standard library left out unless it is alone."""
    if fact["owners"] and not first_party(fact):
        return " ".join(sorted({x.split("/")[1] for x in fact["why"].split()}))
    if fact["kind"] != "library-location":
        return ""
    names = [x.split("/")[4] if x.startswith("/rust/deps/") else x for x in fact["why"].split()]
    return " ".join(sorted(set(names) - {"core", "alloc", "std"})) or "std"


class Evidence:
    def __init__(self, workers):
        self.image, self.fdes, rows = ownership.graph(workers)
        self.extent, places = dict(self.fdes), self.image.locations()
        self.found = {s: f for s, (_, f) in base.scan(self.fdes, workers).items()}
        self.lines = {r[0]: tuple(sorted(x for x in r[3] if x in places)) for r in rows}
        self.beside = collections.defaultdict(set)
        for row in rows:
            for taken in row[2]:
                self.beside[taken].add(("taken", row[0]))
        self.tables()
        windows = [w for w in ownership.load_registry(ROOT)["windows"] if w["target"] == "node115"
                   and w.get("comparison_mode") != "extent-mismatch" and self.extent.get(w["start"]) == w["end"]]
        self.side = {w["start"]: "dependency" if w.get("dependency") else "first-party" for w in windows}
        self.by_shape, self.by_lines = collections.defaultdict(list), collections.defaultdict(list)
        self.by_crate = collections.defaultdict(collections.Counter)
        self.per_crate = collections.defaultdict(collections.Counter)
        for start in self.side:
            self.by_shape[self.found[start]["loose"]].append(start)
            self.by_lines[self.lines[start]].append(start)
            self.by_crate[crates(self.found[start])][self.side[start]] += 1
            for name in set(crates(self.found[start]).split()):
                self.per_crate[name][self.side[start]] += 1

    def tables(self):
        """Functions within 64 bytes of each other in a gap-free run of relocated function pointers."""
        relative, run = self.image.relative, []
        for slot in sorted(x for x, t in relative.items() if t in self.extent) + [1 << 62]:
            if run and slot - run[-1] != 8:
                for a in run:
                    self.beside[relative[a]].update(("table", relative[b]) for b in run if a != b and abs(a - b) <= 64
                                                    and relative[a] != relative[b])
                run = []
            run.append(slot)

    def vote(self, start, pool):
        mine = self.found[start]["exact"]
        sides = {self.side[x] for x in pool if x != start and self.found[x]["exact"] != mine}
        return sides.pop() if len(sides) == 1 else None

    def rule(self, name, start):
        """Side the rule gives to a function, or None. Never looks at the function itself in the registry."""
        fact = self.found[start]
        if name == "fp-location":
            return "first-party" if first_party(fact) else None
        if name == "map-reader":
            return "first-party" if fact["kind"] == "map-reader" else None
        if name == "shape":
            return self.vote(start, self.by_shape[fact["loose"]]) if fact["count"] >= base.MIN_INSTRUCTIONS else None
        if name == "location-set":
            return self.vote(start, self.by_lines[self.lines[start]]) if self.lines[start] else None
        if name == "crate":
            key = crates(fact)
            if not key or key == "std":
                return None
            votes = collections.Counter(self.by_crate[key])
            votes[self.side.get(start)] -= 1
            total = votes["dependency"] + votes["first-party"]
            return "dependency" if total >= 10 and votes["dependency"] >= 0.98 * total else None
        if name == "each-crate":
            names = set(crates(fact).split())
            if fact["kind"] != "library-location" or not names or names & GENERIC:
                return None
            for crate in names:
                votes = collections.Counter(self.per_crate[crate])
                votes[self.side.get(start)] -= 1
                total = votes["dependency"] + votes["first-party"]
                if total < 10 or votes["dependency"] < 0.98 * total:
                    return None
            return "dependency"
        for how in ("table", "taken"):
            sides = {self.side[x] for h, x in self.beside[start] if h == how and x in self.side and x != start}
            if sides == {"dependency"}:
                return "dependency"
        return None

    def decide(self, start):
        return next(((name, side) for name in RULES if (side := self.rule(name, start))), ("undecided", "?"))


def listed():
    lines = (PACKET / "functions.tsv").read_text().splitlines()
    return [dict(zip(COLUMNS, line.split("\t"))) for line in lines[1:]]


def size(row):
    return int(row["end_va"], 16) - int(row["start_va"], 16)


def tally(table, name):
    result = collections.defaultdict(lambda: [0, 0])
    for row in table:
        result[name(row)][0] += 1
        result[name(row)][1] += size(row)
    return dict(sorted(result.items()))


def write(workers):
    rows = [(int(r["start_va"], 16), int(r["end_va"], 16)) for r in listed()]
    proof = Evidence(workers)
    if any(proof.extent.get(s) != e for s, e in rows):
        raise ValueError("A listed function is not an unwind range")
    holdout = {name: collections.Counter() for name in (*RULES, "undecided")}
    for start, truth in proof.side.items():
        name, side = proof.decide(start)
        holdout[name][f"{truth} called {side}"] += 1
    alone = collections.Counter(f"{truth} called {proof.rule('each-crate', s)}" for s, truth in proof.side.items()
                                if proof.rule("each-crate", s))
    wrong = sorted(hex(s) for s, truth in proof.side.items() if truth == "first-party" and proof.rule("each-crate", s))
    table = []
    for start, end in rows:
        fact = proof.found[start]
        name, side = ("registered", proof.side[start]) if start in proof.side else proof.decide(start)
        values = hex(start), hex(end), name, side, fact["kind"], crates(fact) or "-", fact["exact"]
        table.append(dict(zip(COLUMNS, values)))
    lines = ["\t".join(COLUMNS)] + ["\t".join(row[c] for c in COLUMNS) for row in table]
    (PACKET / "functions.tsv").write_text(chr(10).join(lines) + chr(10))
    records = {"schema_version": 1, "issue": 3929, "target_sha256": ownership.SHA, "functions": len(rows),
               "bytes": sum(e - s for s, e in rows), "kinds": tally(table, lambda r: r["kind"]),
               "rule_and_side": tally(table, lambda r: r["rule"] + " / " + r["side"]),
               "registry_snapshot": {"whole_function_windows": len(proof.side),
                                     "holdout": {k: dict(sorted(v.items())) for k, v in holdout.items()},
                                     "each_crate_alone": {"counts": dict(sorted(alone.items())), "wrong": wrong}}}
    (PACKET / "records.json").write_text(json.dumps(records, indent=1, sort_keys=True) + chr(10))


def check(table, found):
    seen = set()
    for row in table:
        start, end = int(row["start_va"], 16), int(row["end_va"], 16)
        if start in seen or start not in found or found[start][0] != end:
            raise ValueError(f"Bad or repeated extent at {start:#x}")
        seen.add(start)
        fact = found[start][1]
        if (row["kind"], row["crates"], row["shape"]) != (fact["kind"], crates(fact) or "-", fact["exact"]):
            raise ValueError(f"Kind, crates or shape differs at {start:#x}")
        if row["rule"] != "registered" and (row["rule"] == "fp-location") != first_party(fact):
            raise ValueError(f"First-party Location rule differs at {start:#x}")
        if row["rule"] in ("fp-location", "map-reader") and row["side"] != "first-party":
            raise ValueError(f"Side differs at {start:#x}")


def controls(table, found):
    """Corrupt one row at a time; every corruption must be rejected."""
    located = next(i for i, r in enumerate(table) if r["rule"] == "fp-location")
    changes = [(0, "end_va", "0x1"), (0, "kind", "changed"), (0, "crates", "changed"), (0, "shape", "0" * 16),
               (located, "side", "dependency"), (located, "rule", "undecided")]
    for index, field, value in changes:
        try:
            check(table[:index] + [dict(table[index], **{field: value})] + table[index + 1:], found)
        except ValueError:
            continue
        raise AssertionError(f"Control not rejected: {field}")
    return len(changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--write", action="store_true", help="refresh functions.tsv and records.json from the registry")
    args = parser.parse_args()
    if args.write:
        write(args.workers)
    table, records = listed(), json.loads((PACKET / "records.json").read_text())
    extent = dict(ownership.load_fdes(ownership.TARGET.read_bytes()))
    starts = [int(r["start_va"], 16) for r in table]
    found = base.scan([(s, extent.get(s, s)) for s in starts], args.workers)
    check(table, found)
    if tally(table, lambda r: r["rule"] + " / " + r["side"]) != records["rule_and_side"]:
        raise ValueError("records.json does not match functions.tsv")
    for name, (count, total) in sorted(records["rule_and_side"].items(), key=lambda x: -x[1][1]):
        print(f"{name:27} {count:5} functions {total:9,} bytes")
    print(f"Checked {len(table)} functions against the target; {controls(table, found)} of 6 corruptions rejected.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        print(f"owner evidence: {error}", file=sys.stderr)
        sys.exit(1)
