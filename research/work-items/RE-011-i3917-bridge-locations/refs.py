"""List the functions that load each bridge Location record (RIP-relative lea), by complete .eh_frame FDE.

Static analysis only: reads artifacts/node/115/hl-node as data. FDE extents come from the RE-001 function owners table.
  refs.py    print one line per lea: record, file:line:column, instruction address, FDE start..end, registered owner
"""
import bisect, gzip, io, json, re, struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", re.S)


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    text = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
    base, off, size = text["sh_addr"], text["sh_offset"], text["sh_size"]
    records = {int(r["address"], 16): r for r in json.loads((HERE / "records.json").read_text())["records"]}
    fdes = []
    for line in gzip.open(OWNERS, "rt"):
        p = line.rstrip("\n").split("\t")
        if p[0].startswith("0x"):
            fdes.append((int(p[0], 16), int(p[1], 16), p[5], p[8]))
    fdes.sort()
    starts = [f[0] for f in fdes]
    blob = data[off:off + size]
    hits = []
    for m in LEA.finditer(blob):
        i = m.start()
        va = base + i + 7 + struct.unpack_from("<i", blob, i + 3)[0]
        if va in records:
            ins = base + i
            k = bisect.bisect_right(starts, ins) - 1
            f = fdes[k] if k >= 0 and fdes[k][0] <= ins < fdes[k][1] else None
            hits.append((va, ins, f))
    for va, ins, f in sorted(hits):
        r = records[va]
        where = "%#x..%#x owner=%s registered=%s" % (f[0], f[1], f[2], f[3] or "-") if f else "outside every FDE"
        print("%#x %s:%d:%d lea at %#x in %s" % (va, r["file"], r["line"], r["column"], ins, where))
    used = {h[0] for h in hits}
    print(len(hits), "lea references;", len(used), "of", len(records), "records referenced")


if __name__ == "__main__":
    main()
