"""RE-001: direct-call closure of each component exact windows into the uncompared FDE residual.

Reads node #115 as data (never executed), the pinned window projection and residual.tsv of
RE-001-node115-fde-residual-ledger. For every first-party exact window it decodes direct
call/jmp rel32 targets with Capstone and keeps the targets that start an uncompared FDE
extent. For each such target it finds every direct call/jmp rel32 site in .text that reaches
it, keeps only sites that are instruction boundaries of the disassembled containing FDE, and
records the owners of those callers. A target whose verified callers all belong to one
component is a scope-closure candidate for it. That is an inference: indirect callers
(vtables, function pointers) are not seen, and a sole caller does not show whether the
callee is first-party source or a dependency generic instantiated for that component.
"""
import argparse, bisect, collections, csv, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEDGER = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(LEDGER))
from fde_extents import fde_extents  # noqa: E402
import ledger  # noqa: E402
import capstone  # noqa: E402


def text_section(data):
    """(sh_addr, sh_offset, sh_size) of .text from the ELF64 section headers."""
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    def sh(i):
        return struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
    strtab = sh(shstrndx)
    for i in range(shnum):
        h = sh(i)
        name = data[strtab[4] + h[0]:data.index(bytes(1), strtab[4] + h[0])]
        if name == b".text":
            return h[3], h[4], h[5]
    raise ValueError("no .text")


def build():
    path = ROOT / ledger.TARGET
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != ledger.SHA256:
        sys.exit("node #115 artifact digest mismatch")
    base, off, size = text_section(data)
    windows = ledger.load_projection()["windows"]
    owner, wend = {}, {}
    for w in windows:
        owner[w["start"]] = "dependency:" + w["dependency"] if "dependency" in w else w["component"]
        wend[w["start"]] = w["end"]
    with open(LEDGER / "residual.tsv", newline="") as fh:
        residual = {int(r["start_va"], 16): r for r in csv.DictReader(fh, delimiter="\t")}
    _, ordered, _ = fde_extents(data)
    fdes = sorted((f["start"], f["end"]) for f in ordered if f["section"] == ".text")
    fstarts = [a for a, _ in fdes]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(a, b):
        return data[a - base + off:b - base + off]

    comps = collections.defaultdict(list)
    for w in windows:
        if "component" in w and "source" in w and w["source"].get("length", w["end"] - w["start"]) == w["end"] - w["start"]:
            comps[w["component"]].append(w["start"])
    reached = collections.defaultdict(set)
    for comp, starts in comps.items():
        for s in sorted(set(starts)):
            if s not in fstarts[bisect.bisect_left(fstarts, s):bisect.bisect_left(fstarts, s) + 1]:
                continue
            for i in md.disasm(body(s, wend[s]), s):
                if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"):
                    dst = int(i.op_str, 16)
                    if dst in residual:
                        reached[dst].add(comp)
    blob = data[off:off + size]
    sites = collections.defaultdict(set)
    for opcode in (b"\xe8", b"\xe9"):
        p = blob.find(opcode)
        while p != -1:
            if p + 5 <= size:
                dst = base + p + 5 + struct.unpack_from("<i", blob, p + 1)[0]
                if dst in reached:
                    sites[dst].add(base + p)
            p = blob.find(opcode, p + 1)
    boundaries = {}
    callers = collections.defaultdict(set)
    for dst in reached:
        for site in sites[dst]:
            i = bisect.bisect_right(fstarts, site) - 1
            if i < 0 or not fdes[i][0] <= site < fdes[i][1]:
                continue
            f = fdes[i]
            if f not in boundaries:
                boundaries[f] = {x.address for x in md.disasm(body(*f), f[0])}
            if site in boundaries[f]:
                callers[dst].add(f[0])
    rows = []
    for dst in sorted(reached):
        own = collections.Counter(owner.get(c, "uncompared") for c in callers[dst])
        kinds = set(own)
        rows.append({"va": hex(dst), "size": int(residual[dst]["size"]), "reached_from": sorted(reached[dst]),
                     "verified_direct_callers": len(callers[dst]),
                     "caller_owners": dict(sorted(own.items())),
                     "sole_component": next(iter(kinds)) if len(kinds) == 1 and next(iter(kinds)) in comps else None,
                     "neighbour_inference": residual[dst]["same_neighbour_attribution_inference"]})
    per = {}
    for comp in sorted(comps):
        mine = [r for r in rows if comp in r["reached_from"]]
        sole = [r for r in mine if r["sole_component"] == comp]
        per[comp] = {"exact_windows_scanned": len(set(comps[comp])),
                     "uncompared_direct_targets": len(mine),
                     "uncompared_direct_target_bytes": sum(r["size"] for r in mine),
                     "sole_component_targets": len(sole),
                     "sole_component_target_bytes": sum(r["size"] for r in sole),
                     "sole_component_by_neighbour_inference": dict(sorted(collections.Counter(
                         r["neighbour_inference"] or "mixed-or-edge" for r in sole).items()))}
    summary = {"ledger_registry": json.loads((LEDGER / "summary.json").read_text())["registry"],
               "target": {"path": ledger.TARGET, "sha256": ledger.SHA256},
               "uncompared_targets": len(rows), "uncompared_target_bytes": sum(r["size"] for r in rows),
               "sole_component_targets": sum(1 for r in rows if r["sole_component"]),
               "sole_component_target_bytes": sum(r["size"] for r in rows if r["sole_component"]),
               "components": per}
    return summary, rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    summary, rows = build()
    out = {"summary.json": (json.dumps(summary, indent=1, sort_keys=True) + chr(10)).encode(),
           "targets.json": (json.dumps(rows, indent=1, sort_keys=True) + chr(10)).encode()}
    if a.write:
        for n, b in out.items():
            (HERE / n).write_bytes(b)
        print("written")
        return
    bad = [n for n, b in out.items() if (HERE / n).read_bytes() != b]
    if bad:
        sys.exit("mismatch: " + ", ".join(bad))
    print("closure.py: OK", summary["uncompared_targets"], "targets,", summary["sole_component_targets"], "sole-component")


if __name__ == "__main__":
    main()
