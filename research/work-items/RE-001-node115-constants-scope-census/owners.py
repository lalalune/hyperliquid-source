#!/usr/bin/env python3
"""Who references AwsName name table A (0x63f8788, 79 x 16 B) and the f64 table (0x4671d0, 79 x 8 B)?

Three static checks on the node 115 ELF (read as data): (1) R_X86_64_RELATIVE relocations whose addend lands in
a table (data pointers into it), (2) capstone-confirmed RIP-relative operands, taken from census.json, and (3) raw
disp32 candidate sites (tails 4/5/6/8) that lie outside every FDE, where census.py does not look.
Writes owners.json with --write, else compares byte for byte."""
import bisect, importlib.util, json, struct, sys
from pathlib import Path
import numpy as np
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("constants_census", HERE / "census.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
TABLES = [("awsname-names-a", 0x63f8788, 79 * 16), ("awsname-f64", 0x4671d0, 79 * 8)]


def main():
    data = (c.ROOT / c.TARGET).read_bytes()
    secs = c.sections(data)
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    out = {}
    for name, lo, sz in TABLES:
        out[name] = {"va": hex(lo), "size": sz, "data_relocations_into": [], "code_fdes": [], "sites_outside_fdes": []}
    for i in range(rela["size"] // 24):
        off, info, add = struct.unpack_from("<QQq", data, rela["offset"] + 24 * i)
        for name, lo, sz in TABLES:
            if lo <= add < lo + sz:
                out[name]["data_relocations_into"].append([hex(off), hex(add), info & 0xffffffff])
    cen = json.loads((HERE / "census.json").read_text())
    for r in cen["rows"]:
        for name in out:
            if name in r["anchors"]:
                out[name]["code_fdes"].append({"start": r["start"], "end": r["end"], "components": r["components"]})
    fdes = sorted({(f["start"], f["end"]) for f in c.fde_extents(data)[1]})
    starts = [f[0] for f in fdes]
    text = next(s for s in secs if s["name"] == ".text")
    buf = np.frombuffer(data, dtype=np.uint8, count=text["size"], offset=text["offset"])
    for k in range(4):
        n = (len(buf) - k) // 4
        disp = np.frombuffer(buf[k:k + 4 * n].tobytes(), dtype="<i4").astype(np.int64)
        pos = text["address"] + k + 4 * np.arange(n, dtype=np.int64)
        for tail in (4, 5, 6, 8):
            tgt = pos + tail + disp
            for name, lo, sz in TABLES:
                for p in pos[(tgt >= lo) & (tgt < lo + sz)].tolist():
                    i = bisect.bisect_right(starts, p) - 1
                    if not (i >= 0 and p < fdes[i][1]):
                        out[name]["sites_outside_fdes"].append(hex(p))
    for v in out.values():
        v["sites_outside_fdes"] = sorted(set(v["sites_outside_fdes"]))
    blob = (json.dumps(out, indent=1, sort_keys=True) + "\n").encode()
    if "--write" in sys.argv:
        (HERE / "owners.json").write_bytes(blob)
    elif (HERE / "owners.json").read_bytes() != blob:
        sys.exit("owners.json mismatch")
    for name, v in out.items():
        print(name, "data relocs into", len(v["data_relocations_into"]), "code FDEs", [(f["start"], f["components"]) for f in v["code_fdes"]],
              "sites outside FDEs", len(v["sites_outside_fdes"]))


if __name__ == "__main__":
    main()
