"""Closing table of the order book in node #115: evidence done and missing per kind (issue 3915).

Input is the counted set of inventory.tsv. The binary is read as data and never run.
  bodies   byte_progress.load_coverage, a fresh comparison of every window: raw equal, equal outside relocations, unequal, none
  calls    distinct call, jump and address targets that are functions, with a reviewed equal window or without
  data     distinct RIP-relative destinations outside .text, covered by a reviewed data window or not
  unwind   call frame record and exception table of each counted function, covered by a reviewed data window or not
Usage: python3 closing.py [--write]   (writes closing.json, missing-data.tsv and missing-calls.tsv)
"""
import bisect, collections, csv, json, sys
from pathlib import Path
from capstone import CS_ARCH_X86, CS_MODE_64, Cs, x86

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import elf_index  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402
import inventory as inv  # noqa: E402
from byte_progress import load_coverage  # noqa: E402


def counted():
    with (PACKET / "inventory.tsv").open() as stream:
        return {int(r["start_va"], 16): (int(r["end_va"], 16), r["set"]) for r in csv.DictReader(stream, delimiter="\t")}


def tally(pairs):
    out = collections.defaultdict(lambda: [0, 0])
    for key, size in pairs:
        out[key][0] += 1
        out[key][1] += size
    return {k: {"count": n, "bytes": b} for k, (n, b) in sorted(out.items())}


def bodies(mine):
    components = json.loads((ROOT / "research/components.json").read_text())["components"]
    cover = {w["start"]: w for w in load_coverage(ROOT, "research/byte-windows.json", components)["windows"]
             if w["target"] == "node115"}
    kind = {}
    for va, (end, group) in mine.items():
        w = cover.get(va)
        if w is None or w["end"] != end:
            kind[va] = "no equal body, set " + group
        elif w["raw_equal"]:
            kind[va] = "raw equal"
        else:
            kind[va] = "equal outside relocations" if w["relocation_qualified"] else "differs outside relocations"
    return kind


def coverage():
    index = json.loads((ROOT / "research/data-windows.json").read_text())
    wins = list(index["data_windows"])
    for shard in index["shards"]:
        wins += json.loads((ROOT / shard).read_text())["data_windows"]
    cov = sorted((w["address"], w["address"] + w["size"]) for w in wins if w.get("target") == "node115")

    def covered(at):
        i = bisect.bisect_right(cov, (at, 1 << 64)) - 1
        return i >= 0 and at < cov[i][1]
    return covered


def data_refs(mine, raw, covered):
    secs = [s for s in elf_index.sections(raw) if s["flags"] & 2 and s["address"]]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    text = next(s for s in secs if s["name"] == ".text")
    refs = collections.defaultdict(set)
    for va, (end, _) in mine.items():
        at = text["offset"] + va - text["address"]
        for ins in md.disasm(raw[at:at + end - va], va):
            for op in ins.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    refs[ins.address + ins.size + op.mem.disp].add(va)
    out = {}
    for to, users in refs.items():
        name = next((s["name"] for s in secs if s["address"] <= to < s["address"] + s["size"]), "-")
        if name == ".text":
            continue
        out[to] = (name, covered(to), users)
    return out


def main():
    mine = counted()
    kind = bodies(mine)
    F, callers, callees = inv.graph()
    reg = inv.registry()
    targets = collections.defaultdict(set)
    for va in mine:
        for to in callees[va]:
            targets[to].add(va)

    def state(to):
        w = reg.get(to)
        if to in mine:
            return "counted, " + ("equal body" if "equal" in kind[to] and not kind[to].startswith("no ") else "no equal body")
        if w and w["end"] == F.by[to][1] and w.get("comparison_mode") != "extent-mismatch":
            return "other owner, equal body"
        return "other owner, no equal body"
    calls = {to: state(to) for to in targets}
    raw, covered = (ROOT / "artifacts/node/115/hl-node").read_bytes(), coverage()
    data = data_refs(mine, raw, covered)
    fdes = unwind.Image(raw).fdes
    frames = collections.Counter()
    for va in mine:
        frames["call frame record " + ("covered" if covered(fdes[va]["fde"]) else "not covered")] += 1
        if fdes[va]["lsda"] is not None:
            frames["exception table " + ("covered" if covered(fdes[va]["lsda"]) else "not covered")] += 1
    out = {"counted": len(mine),
           "bodies": tally((k, mine[va][0] - va) for va, k in kind.items()),
           "calls": tally((k, F.by[to][1] - to) for to, k in calls.items()),
           "data": dict(sorted(collections.Counter(f"{n} {'covered' if c else 'not covered'}" for n, c, _ in data.values()).items())),
           "unwind": dict(sorted(frames.items()))}
    print(json.dumps(out, indent=1))
    if "--write" in sys.argv:
        (PACKET / "closing.json").write_text(json.dumps(out, indent=1) + "\n")
        (PACKET / "missing-data.tsv").write_text("address\tsection\tusers\n" + "".join(
            f"{to:#x}\t{n}\t{' '.join(hex(u) for u in sorted(us)[:8])}\n" for to, (n, c, us) in sorted(data.items()) if not c))
        (PACKET / "missing-calls.tsv").write_text("target\tsize\tstate\tcounted_callers\n" + "".join(
            f"{to:#x}\t{F.by[to][1] - to}\t{k}\t{len(targets[to])}\n" for to, k in sorted(calls.items()) if "no equal" in k))
    for va, k in sorted(kind.items()):
        if k.startswith("differs"):
            print(hex(va), mine[va][0] - va, k, reg[va]["id"])


if __name__ == "__main__":
    main()
