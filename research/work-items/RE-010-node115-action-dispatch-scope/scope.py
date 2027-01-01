"""List the functions that node #115 dispatches actions with, and what is still open about that list.

Static analysis only; the captured binary is read as data and never run.
Without arguments the recorded files are checked against the target; --write records them again.
"""
import argparse, collections, csv, importlib.util, io, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    "action_entry_inventory_115_scope", PACKET.parent / "RE-010-node115-action-entry-inventory/inventory.py")
entries = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(entries)
ownership = entries.ownership

GROUP_ROUTERS = (0x2bdb920, 0x4d90ba0, 0x4d90d40)
KEY_ROUTERS = (0x2bdb5b0, 0x4e0fd10, 0x4e10080)
SELECTORS = GROUP_ROUTERS + KEY_ROUTERS
TAG_BASE, UNTAGGED_INDEX, NEAR = 0x86, 0x14, 48
FEW_CALLERS = 20
COLUMNS = ("start", "end", "bytes", "role", "detail", "callers", "callers_outside", "address_taken", "locations",
           "owner", "compared")
SWITCH_COLUMNS = ("start", "end", "bytes", "tag_decodes", "callers", "role", "owner")


class Facts:
    """References between unwind ranges, read from the target alone."""

    def __init__(self):
        self.target, self.entry_set, *_ = entries.build()
        self.image, fdes, rows = ownership.graph(8)
        self.end = dict(fdes)
        self.components = json.loads((ROOT / "research/components.json").read_text())["components"]
        locations = self.image.locations()
        self.refs, self.callers, self.paths = dict(), collections.defaultdict(set), dict()
        for start, branches, taken, data, _ in rows:
            found = set(t for t in branches | taken if t in self.end)
            found.discard(start)
            self.refs[start] = found
            for t in found:
                self.callers[t].add(start)
            self.paths[start] = sorted(set(
                name for name in (ownership.component(locations[d], self.components) for d in data if d in locations) if name))
        self.pointed = set(t for place, t in self.image.relative.items()
                           if t in self.end and not self.image.within(place, ".got"))
        named = set(v for pair in entries.COPIES.values() for v in pair)
        self.router_callers = set(c for pair in entries.COPIES.values() for c in self.callers[pair[0]]) - named
        self.entry_set -= self.router_callers
        arms = set(t for r in SELECTORS for t in self.refs[r] if len(self.callers[t]) <= FEW_CALLERS)
        self.group_set = (arms | set(SELECTORS)) - self.entry_set
        self.base = self.entry_set | self.group_set
        self.router_callers -= self.base
        direct = set(t for s in self.base for t in self.refs[s]) - self.base
        self.private = set(t for t in direct if t not in self.pointed and self.callers[t] <= self.base)
        self.private -= self.router_callers
        self.names = collections.defaultdict(list)
        for row in csv.DictReader((entries.PACKET / "entries.tsv").read_text().splitlines(), delimiter="\t", strict=True):
            for kind in ("wrapper", "handler"):
                if row[kind + "_va"] != "-":
                    self.names[int(row[kind + "_va"], 16)].append(" ".join((row["copy"], row["variant"], kind)))

    def detail(self, start):
        if start in self.names:
            return self.names[start][0]
        if start in SELECTORS:
            return "group router" if start in GROUP_ROUTERS else "key selector router"
        near = sorted(self.callers[start] & self.base)[:3]
        return "from " + ", ".join(self.names[c][0] if c in self.names else hex(c) for c in near) if near else "-"

    def row(self, start, role):
        callers = self.callers[start]
        return [hex(start), hex(self.end[start]), self.end[start] - start, role, self.detail(start), len(callers),
                len(callers - self.base), int(start in self.pointed), ",".join(self.paths[start]) or "-"]


def action_switches(facts):
    """Functions that turn the first word of an Action into its variant index.

    The enum keeps its tag in a niche: index = word - 0x86, and 0x14 when that borrows. Compiled code therefore
    compares with or subtracts 0x86 and loads 0x14 within a few instructions. Returns start -> number of decodes.
    """
    found = dict()
    needle = TAG_BASE.to_bytes(4, "little")
    for start in sorted(facts.end):
        offset = facts.image.offset(start)
        body = facts.image.data[offset:offset + facts.end[start] - start]
        if needle not in body:
            continue
        tags, loads = [], []
        for address, _, name, operands in facts.target.engine.disasm_lite(body, start):
            if name in ("sub", "cmp") and operands.endswith(", %#x" % TAG_BASE):
                tags.append(address)
            elif name == "mov" and operands.endswith(", %#x" % UNTAGGED_INDEX):
                loads.append(address)
        decodes = [a for a in tags if any(abs(a - b) < NEAR for b in loads)]
        if decodes:
            found[start] = len(decodes)
    return found


def switch_rows(facts, roles, owners):
    return [[hex(s), hex(facts.end[s]), facts.end[s] - s, n, len(facts.callers[s]), roles.get(hex(s), "-"),
             owners.get(s, ("-", 0))[0]] for s, n in sorted(action_switches(facts).items())]


def registry(facts):
    """Owner and comparison state of every whole-function window registered now."""
    found = dict()
    for w in ownership.load_registry(ROOT)["windows"]:
        if w.get("target", "node115") == "node115" and facts.end.get(w["start"]) == w["end"]:
            found[w["start"]] = ("dependency:" + w["dependency"] if w.get("dependency") else w["component"],
                                 int(w.get("comparison_mode") != "extent-mismatch"))
    return found


def build(facts, owners):
    """Rows for entries, group scope, private callees and the other windows registered for the component."""
    roles = [(s, "entry") for s in facts.entry_set] + [(s, "group") for s in facts.group_set]
    roles += [(s, "private") for s in facts.private] + [(s, "caller") for s in facts.router_callers]
    listed = set(s for s, _ in roles)
    roles += [(s, "registered") for s, (name, _) in owners.items() if name == "action-dispatch" and s not in listed]
    rows = []
    for start, role in sorted(roles):
        row = facts.row(start, role)
        rows.append(row + list(owners.get(start, ("-", 0))))
    return rows


def lead_rows(facts, rows):
    """Where the 405 functions allocated to this component by address proximity belong."""
    table = dict((r[0], r) for r in rows)
    out = []
    for row in csv.DictReader((PACKET / "leads.tsv").read_text().splitlines(), delimiter="\t", strict=True):
        start = int(row["start"], 16)
        if facts.end.get(start) != int(row["end"], 16):
            raise ValueError("%s is not one unwind range" % row["start"])
        mine = table.get(row["start"])
        if mine:
            kind = "listed " + mine[3]
        elif facts.paths[start]:
            kind = "Location of another component"
        else:
            kind = "called from outside" if facts.callers[start] - facts.base else "no direct caller"
        out.append((kind, facts.end[start] - start))
    return out


def summarize(facts, rows, switches):
    def total(chosen):
        return dict(functions=len(chosen), bytes=sum(r[2] for r in chosen))

    def library(r):
        return r[9].startswith("dependency:")

    core = [r for r in rows if r[3] in ("entry", "group")]
    own = [r for r in core if not library(r) and r[9] in ("-", "action-dispatch")]
    private = [r for r in rows if r[3] == "private"]
    opened = [r for r in private if r[9] == "-" and r[8] == "-"]
    leads = collections.defaultdict(lambda: [0, 0])
    for kind, size in lead_rows(facts, rows):
        leads[kind][0] += 1
        leads[kind][1] += size
    return dict(
        schema_version=1, issue=3924, component="action-dispatch", target_sha256=ownership.SHA,
        roles=dict((k, total([r for r in rows if r[3] == k])) for k in ("entry", "group", "private", "caller", "registered")),
        core_registered_elsewhere=total([r for r in core if not library(r) and r[9] not in ("-", "action-dispatch")]),
        core_library=total([r for r in core if library(r)]),
        core_owned=total(own), core_owned_compared=total([r for r in own if r[10]]),
        core_owned_with_location=total([r for r in own if r[8] != "-"]),
        private_with_location=total([r for r in private if r[9] == "-" and r[8] != "-"]),
        private_open_owner=total(opened),
        registered_without_dispatch_caller=total([r for r in rows if r[3] == "registered" and r[5] == r[6]]),
        private_registered=dict(sorted(collections.Counter(r[9] for r in private if r[9] != "-").items())),
        action_switches=dict(
            functions=len(switches), in_core=sum(r[5] in ("entry", "group") for r in switches),
            owners=dict(sorted(collections.Counter(r[6] for r in switches).items()))),
        allocated_leads=dict((k, dict(functions=v[0], bytes=v[1])) for k, v in sorted(leads.items())))


def render(rows, columns=COLUMNS):
    out = io.StringIO()
    writer = csv.writer(out, delimiter="\t", lineterminator="\n")
    writer.writerow(columns)
    writer.writerows(rows)
    return out.getvalue()


def parse(text, columns=COLUMNS, numbers=(2, 5, 6, 7, 10)):
    rows = [list(r) for r in csv.reader(text.splitlines(), delimiter="\t", strict=True)]
    if tuple(rows[0]) != columns:
        raise ValueError("Unexpected columns")
    for r in rows[1:]:
        for i in numbers:
            r[i] = int(r[i])
    return rows[1:]


def check(facts, records, text, switch_text):
    """Target facts must match exactly. Owner and comparison columns are a snapshot of the registry."""
    rows = parse(text)
    for r in rows:
        if r[:9] != facts.row(int(r[0], 16), r[3]):
            raise ValueError("%s differs from the target" % r[0])
    for role, live in (("entry", facts.entry_set), ("group", facts.group_set), ("private", facts.private),
                       ("caller", facts.router_callers)):
        if set(int(r[0], 16) for r in rows if r[3] == role) != live:
            raise ValueError("The list of %s functions differs from the target" % role)
    switches = parse(switch_text, SWITCH_COLUMNS, (2, 3, 4))
    roles = dict((r[0], r[3]) for r in rows)
    if [r[:6] for r in switches] != [r[:6] for r in switch_rows(facts, roles, dict())]:
        raise ValueError("action-switches.tsv differs from the target")
    if records != summarize(facts, rows, switches):
        raise ValueError("records.json differs from the tables")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    facts = Facts()
    if args.write:
        owners = registry(facts)
        rows = build(facts, owners)
        switches = switch_rows(facts, dict((r[0], r[3]) for r in rows), owners)
        (PACKET / "action-switches.tsv").write_text(render(switches, SWITCH_COLUMNS))
        (PACKET / "scope.tsv").write_text(render(rows))
        (PACKET / "records.json").write_text(json.dumps(summarize(facts, rows, switches), indent=1) + "\n")
    records = json.loads((PACKET / "records.json").read_text())
    check(facts, records, (PACKET / "scope.tsv").read_text(), (PACKET / "action-switches.tsv").read_text())
    print(json.dumps(records, indent=1))
    print("Verified against node 115.")


if __name__ == "__main__":
    main()
