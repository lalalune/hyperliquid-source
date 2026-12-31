"""Re-read the boundaries behind the December 27 R2 corrections on #115."""
import csv
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
INVENTORY = HERE.parent / "RE-001-node115-vaults-binary-inventory"
RULES = HERE.parent / "RE-001-node115-ownership-rules"
sys.path.insert(0, str(INVENTORY))
import scan

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = {0x1ed3f10: (0x64256d0, 0x292dd30), 0x40737f0: (0x6480b80, 0x44dc290),
       0x4e13b30: (0x649ad18, 0x4d9c2d0)}
ENUM = {0x28bb610: (0x643e0e0, 0x1defea0, 0x1e23c40),
        0x44a7ec0: (0x648a598, 0x3f7d250, 0x3fb8b50)}
SEQ = {0x2248b10: (0x274bfc0, 0x274c270), 0x413fd30: (0x366b9f0, 0x366b850),
       0x52962f0: (0x4d6e440, 0x4d6df50)}
RESOLVED = 0x4e13b30


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def main():
    require(scan.SHA == SHA, "target")
    scan._start()  # Image reads and verifies the digest before decoding.
    im = scan._IM
    _, frames, _ = scan.fde_extents(im.data)
    fdes = {r["start"]: (r["start"], r["end"], r["lsda"] or 0)
            for r in frames if r["section"] == ".text"}
    outer = set(REL) | set(ENUM) | set(SEQ)
    selected = outer | {p for _, p in REL.values()} | {p for _, a, b in ENUM.values() for p in (a, b)}
    selected.update(p for pair in SEQ.values() for p in pair)
    rows = {r.start: r for r in map(scan.Row._make, scan._scan([fdes[p] for p in sorted(selected)]))}
    require(all(r.decoded for r in rows.values()), "truncated decode")
    with (RULES / "effects.tsv").open() as f:
        rules = {int(r["address"], 16): r for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)}
    print(SHA, len(rows), "fresh FDE decodes", flush=True)
    size = 0
    for va in sorted(outer):
        r, ruling = rows[va], rules[va]
        n = r.end-va
        require(n == int(ruling["bytes"]) and ruling["rule"] == "R2" and
                ruling["owner_under_rules"] == "foundation/vendored-crates", "ruling")
        size += n if va != RESOLVED else 0
        require(not r.texts and not r.inline, "outer text")
        refs = {d for _, _, d, _ in r.refs}
        calls = [(va+at, d) for at, kind, d in r.calls if kind == "call"]
        lines = {im.location(p) for p in refs} - {None}
        print(hex(va), n, sorted((file.split("z_vendor/")[-1], line, col) for file, line, col in lines), flush=True)
        if va in REL:
            table, visitor = REL[va]
            require(table in refs and im.relative[table+24] == visitor, "visitor slot")
            require("adjacently tagged enum VaultRelationship" in rows[visitor].texts, "visitor text")
            print("  table", hex(table), "+24 ->", hex(visitor), "at",
                  [hex(va+a) for a, _, d, _ in r.refs if d == table], flush=True)
        if va in ENUM:
            table, first, second = ENUM[va]
            require(table not in refs and [im.slice_at(table+i) for i in (0, 16)] == ["D", "U"], "variant pair")
            for dest in (first, second):
                site, = [at for at, d in calls if d == dest]
                require(any(d == table for _, _, d, _ in rows[dest].refs), "variant reader")
                print("  call", hex(site), "->", hex(dest), "->", hex(table), "D U", flush=True)
        if va in SEQ:
            for dest, count in zip(SEQ[va], (5, 3)):
                sites = [hex(at) for at, d in calls if d == dest]
                child = rows[dest]
                require(len(sites) == count and set("nsm") <= set(child.texts + child.inline), "row keys")
                print("  calls", " ".join(sites), "->", hex(dest), "n s m", flush=True)
        if va != RESOLVED:
            require(all(im.location(p) or (va in REL and p == REL[va][0]) for p in refs), "other direct data")
            require(lines and all("z_vendor/" in file for file, _, _ in lines), "non-vendor file")
    require(len(outer)-1 == 7 and size == 14496, "extent sum")
    print("7 reviewed extents", size, "bytes, plus", hex(RESOLVED), "already library", flush=True)


if __name__ == "__main__":
    main()
