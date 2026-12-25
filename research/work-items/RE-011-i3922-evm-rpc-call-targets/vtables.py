"""Function pointers inside the .data.rel.ro objects that the counted evm-rpc inventory functions reference (issue 3922).

Adapted from RE-005-node115-serialization-call-target-closure/vtables.py. The destinations are the RIP-relative
operands (RE-001 decode.load()) of the counted functions (calltargets.counted_set()) that land in .data.rel.ro.
When one registered data window (research/data-windows/*.json) covers a destination, that window gives the object
extent and every R_X86_64_RELATIVE slot inside it is examined. A destination without a covering data window is a
data-window gap: it is listed in vtable-gaps.tsv and only the 8-byte slot at the destination itself is examined.
A slot whose addend is an .eh_frame function start is a code pointer; its target is classified counted,
registered (a node115 code window starts there) or unregistered, with the compare state from
research/catalogue/byte-coverage.json. Other slots point at data and are counted by section.
Usage: python3 vtables.py [--out DIR]   writes vtable-targets.tsv and vtable-gaps.tsv (to DIR if given).
"""
import bisect
import collections
import csv
import glob
import json
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import calltargets as ct


def data_windows():
    out = []
    for path in sorted(glob.glob(str(ROOT / "research/data-windows/*.json"))):
        for w in json.loads(Path(path).read_text()).get("data_windows", []):
            if w.get("target", "node115") == "node115":
                out.append((w["address"], w["size"], w["id"]))
    return sorted(out)


def main():
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else PACKET
    fs = dict((f[0], f) for f in ct.decode.load())
    counted = ct.counted_set()
    reg = ct.registry()
    state = ct.compare_state()
    with ct.ELF.open("rb") as fh:
        elf = ELFFile(fh)
        rel = dict((r["r_offset"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                   if r["r_info_type"] == 8)
        secs = [(s.name, s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in elf.iter_sections() if s["sh_addr"]]
    rlo, rhi = next((a, b) for n, a, b in secs if n == ".data.rel.ro")
    users = collections.defaultdict(set)
    for a in counted:
        for at, kind, to in fs[a][5]:
            if rlo <= to < rhi:
                users[to].add(a)
    wins = data_windows()
    starts = [w[0] for w in wins]
    rows, gaps, other, objs = [], [], collections.Counter(), set()

    def slot_row(lo, wid, slot):
        t = rel[slot]
        if t not in fs:
            other[next((n for n, a, b in secs if a <= t < b), "?")] += 1
            return
        w = reg.get(t)
        cls = "counted" if t in counted else "registered" if w else "unregistered"
        comp = "evm-rpc" if t in counted else (w["component"] + ("/" + w["dependency"] if w.get("dependency") else "")) if w else ""
        rows.append(dict(object_va=hex(lo), data_window=wid, slot_va=hex(slot), target_va=hex(t),
                         size=fs[t][1] - t, cls=cls, component=comp, window_id=w["id"] if w else "",
                         compare_state=state.get((t, fs[t][1]), "uncompared")))

    for d in sorted(users):
        i = bisect.bisect_right(starts, d) - 1
        cover = [w for w in wins[max(0, i - 2):i + 1] if w[0] <= d < w[0] + w[1]]
        if len(cover) > 1:
            raise SystemExit("%#x: %d covering data windows" % (d, len(cover)))
        if not cover:
            gaps.append(dict(address=hex(d), users=len(users[d]), relative_slot=int(d in rel),
                             slot_target=hex(rel[d]) if d in rel else "", slot_is_function=int(rel.get(d) in fs)))
            if d in rel and (d, 8) not in objs:
                objs.add((d, 8))
                slot_row(d, "", d)
            continue
        lo, size, wid = cover[0]
        if (lo, size) in objs:
            continue
        objs.add((lo, size))
        for slot in range(lo, lo + size, 8):
            if slot in rel:
                slot_row(lo, wid, slot)
    for name, table in (("vtable-targets.tsv", rows), ("vtable-gaps.tsv", gaps)):
        with (out / name).open("w", newline="") as fh:
            wr = csv.DictWriter(fh, list(table[0]), delimiter="\t", lineterminator="\n")
            wr.writeheader()
            wr.writerows(table)
    targets = dict((r["target_va"], r) for r in rows)
    print("data.rel.ro destinations %d, covered by a data window %d, gaps %d"
          % (len(users), len(users) - len(gaps), len(gaps)))
    print("objects examined %d, code-pointer slots %d, distinct targets %d, data-pointer slots %s"
          % (len(objs), len(rows), len(targets), dict(sorted(other.items()))))
    print("targets by class", dict(sorted(collections.Counter(r["cls"] for r in targets.values()).items())))
    print("targets by compare state", dict(sorted(collections.Counter(r["compare_state"] for r in targets.values()).items())))
    for r in sorted(targets.values(), key=lambda r: r["target_va"]):
        if r["cls"] == "unregistered" or r["compare_state"] in ("differs", "uncompared"):
            print("  open", r["target_va"], r["size"], r["cls"], r["component"], r["compare_state"])


if __name__ == "__main__":
    main()
