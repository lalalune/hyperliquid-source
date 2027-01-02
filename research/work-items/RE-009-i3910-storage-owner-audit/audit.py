"""Audit the source owner of node #115 windows credited to storage.

Static analysis only: the captured binary is read as data and never run.
Rules, in the order they are tried (every input is recomputed from the ELF):

  location     the function cites first-party panic Locations outside base/src,
               all of them in files of one component (patterns in
               research/components.json). Base-only Locations are not used here:
               base code is inlined into every crate above it, as in 0x1696b10
  base-segment the function starts between the first and the last function of a
               .text run in which every cited first-party Location is base/src.
               rustc emits a crate into its own objects, and base cannot name
               items of db or l1, which depend on it
  abci-hash    the only reference is a call from a run_maybe_blocking body, and
               that body is called from a function citing l1/src/abci/abci_hash.rs
  base-type    a function equal, outside rel32 and rip-relative fields, to one
               in the base segment; README.md compares callees and data
  wire-type    the window is a field identifier visitor of an alt_evm_decode
               *Wire type, and every reference to it comes from registered
               windows of one other component whose labels name the same type
  none         no rule applies; the registered component is left as it is

Usage: audit.py --write | --check   (--check also requires the registry to
agree with every decided owner)
"""
import argparse, collections, csv, importlib.util, io, json, multiprocessing, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location(
    "fde_ownership_115", ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py")
own = importlib.util.module_from_spec(SPEC)
sys.modules["fde_ownership_115"] = own
SPEC.loader.exec_module(own)
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402

LOW, HIGH = 0x14c2a40, 0x15ed290
ABCI_HASH = "l1/src/abci/abci_hash.rs"
BASE_TYPES = dict([(0x57c41a0, 0x1500470), (0x57d19b0, 0x1500a40), (0x5616b50, 0x15a0290),
                   (0x422f740, 0x15058c0), (0x1740910, 0x15058c0), (0x4773fc0, 0x15058c0)])
WIRE = re.compile(r"^(\w+Wire) field identifier visit_(?:bytes|str) ")
REGISTRY = dict()
FIELDS = ["start", "end", "size", "state", "owner", "rule", "basis"]


class Graph:
    def __init__(self, data):
        self.img = own._image = own.Image(data)
        self.data = data
        rows = own.load_fdes(data)
        self.ends = dict(rows)
        chunks = [rows[i:i + 400] for i in range(0, len(rows), 400)]
        with multiprocessing.get_context("fork").Pool(min(4, multiprocessing.cpu_count())) as pool:
            decoded = [r for part in pool.imap(own.decode, chunks) for r in part]
        sources = self.img.locations()
        self.files = dict()
        self.callers = collections.defaultdict(set)
        self.takers = collections.defaultdict(set)
        for start, branches, taken, refs, _ in decoded:
            cited = sorted(set(sources[d] for d in refs if d in sources))
            cited = [f for f in cited if f.startswith(own.FIRST_PARTY)]
            if cited:
                self.files[start] = cited
            for t in branches:
                self.callers[t].add(start)
            for t in taken:
                self.takers[t].add(start)

    def masked(self, start):
        import capstone
        engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        engine.detail = True
        off = self.img.offset(start)
        body = bytearray(self.data[off:off + self.ends[start] - start])
        for ins in engine.disasm(bytes(body), start):
            at = ins.address - start
            if "[rip" in ins.op_str and ins.disp_size:
                first, size = at + ins.disp_offset, 4  # Capstone reports 2 after a 0x66 prefix
            elif ins.op_str.startswith("0x") and ins.imm_size == 4:
                first, size = at + ins.imm_offset, 4
            else:
                continue
            body[first:first + size] = bytes(size)
        return bytes(body)


def is_base(files):
    return all(f.startswith("base/") for f in files)


def check_segment(graph):
    inside = [a for a in sorted(graph.files) if a in range(LOW, HIGH + 1)]
    if inside[0] != LOW or inside[-1] != HIGH:
        raise ValueError("segment ends must cite first-party Locations")
    for a in inside:
        if not is_base(graph.files[a]):
            raise ValueError("segment cites another crate at " + hex(a))
    return len(inside)


# Base-segment windows that a reviewed owner packet moved out of foundation by type name and call edges
# (13d4fcee0a, node_artifacts types to node-runtime). The address range alone does not decide them.
REVIEWED = ROOT / "research/work-items/RE-001-node115-foundation-node-artifacts-owner/moved.tsv"
with REVIEWED.open() as _fh:
    REVIEWED_MOVES = {int(r["start_va"], 16): r["component"] for r in csv.DictReader(_fh, delimiter="\t")}


def decide(graph, start, components):
    files = graph.files.get(start, [])
    outside = [f for f in files if not f.startswith("base/")]
    if outside:
        owners = sorted(set(own.component(f, components) for f in outside))
        if len(owners) == 1:
            return owners[0], "location", " ".join(files)
        return "", "none", "Locations of several components: " + " ".join(files)
    if start in REVIEWED_MOVES:
        return REVIEWED_MOVES[start], "reviewed-move", "type names and call edges in " + REVIEWED.parent.name
    if start in range(LOW, HIGH + 1):
        if files:
            return "foundation", "base-segment", "own Locations " + " ".join(files)
        near = [c for c in sorted(graph.callers[start]) if c in graph.files and is_base(graph.files[c])]
        seen = " ".join(hex(c) + ":" + graph.files[c][0] for c in near[:2])
        return "foundation", "base-segment", "base callers " + seen if seen else "segment only"
    if start in BASE_TYPES:
        twin = BASE_TYPES[start]
        if graph.masked(start) != graph.masked(twin):
            raise ValueError(hex(start) + " differs from its base copy")
        return "foundation", "base-type", "same function as " + hex(twin) + " in the base segment"
    callers = sorted(graph.callers[start])
    if len(callers) == 1 and not graph.takers[start] and graph.files.get(callers[0]) == ["base/src/u.rs"]:
        via = [c for c in sorted(graph.callers[callers[0]]) if ABCI_HASH in graph.files.get(c, [])]
        if via:
            return "abci", "abci-hash", hex(callers[0]) + " called from " + hex(via[0]) + " " + ABCI_HASH
    wire = wire_type(graph, start)
    if wire:
        return wire
    return "", "none", "callers " + " ".join(hex(c) for c in callers[:4])


def wire_type(graph, start):
    label = REGISTRY.get(start, dict()).get("label", "")
    twin = re.match(r"^masked twin of FDE (0x[0-9a-f]+) ", label)
    if twin:
        if graph.masked(start) != graph.masked(int(twin[1], 16)):
            raise ValueError(hex(start) + " differs from its masked twin")
        label = REGISTRY.get(int(twin[1], 16), dict()).get("label", "")
    name = WIRE.match(label)
    refs = sorted(set(graph.callers[start]) | set(graph.takers[start]))
    if not name or not refs:
        return None
    users = [REGISTRY.get(r) for r in refs]
    if any(u is None or u.get("dependency") or name[1] not in u["label"] for u in users):
        return None
    owners = set(u["component"] for u in users)
    if len(owners) != 1 or owners == set(["storage"]):
        return None
    return owners.pop(), "wire-type", name[1] + " from " + " ".join(hex(r) for r in refs[:4])


def build():
    graph = Graph(own.TARGET.read_bytes())
    cited = check_segment(graph)
    components = json.loads((ROOT / "research/components.json").read_text())["components"]
    registry = dict((w["start"], w) for w in own.load_registry(ROOT)["windows"] if w["target"] == "node115")
    REGISTRY.update(registry)
    pinned = [int(x, 16) for x in (HERE / "registered.txt").read_text().split()]
    with (HERE / "allocated.tsv").open() as handle:
        allocated = [int(r["start"], 16) for r in csv.DictReader(handle, delimiter="\t")]
    rows = []
    for state, starts in (("registered", pinned), ("allocated", allocated)):
        for start in starts:
            end = graph.ends[start]
            values = [hex(start), hex(end), str(end - start), state, *decide(graph, start, components)]
            rows.append(dict(zip(FIELDS, values)))
    return cited, registry, rows


def render(rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, FIELDS, delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    cited, registry, rows = build()
    text = render(rows)
    if args.write:
        (HERE / "audit.tsv").write_text(text)
    elif (HERE / "audit.tsv").read_text() != text:
        raise SystemExit("audit.tsv differs from the recomputed table")
    print("base segment", hex(LOW), hex(HIGH), cited, "functions cite first-party Locations, all base/src")
    for state in ("registered", "allocated"):
        part = [r for r in rows if r["state"] == state]
        count, size = collections.Counter(), collections.Counter()
        for r in part:
            key = (r["owner"] or "undecided", r["rule"])
            count[key] += 1
            size[key] += int(r["size"])
        print(state, len(part), "functions", sum(size.values()), "B")
        for key in sorted(count):
            print("  ", key[0], key[1], count[key], "functions", size[key], "B")
    # A move recorded later in moved-windows.tsv is a reviewed owner change, not a disagreement.
    before = dict((w["start"], w["component"]) for w in restore(list(registry.values())))
    wrong = []
    for r in rows:
        window = registry.get(int(r["start"], 16))
        if r["owner"] and window and not window.get("dependency") \
                and r["owner"] not in (window["component"], before[window["start"]]):
            wrong.append(" ".join([r["start"], "registered", window["component"], "owner", r["owner"], r["rule"]]))
    print("registry disagreements", len(wrong))
    for line in wrong:
        print("  ", line)
    return 1 if args.check and wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
