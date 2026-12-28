"""RE-007 #3920: why the st1 cancel-twin build keeps no unwind record (negative result of README.md).

MIT. For each FDE-less window of RE-007-node115-dex-registry-st1-cancel-twins whose code a function of that build
gives again, prints the trailing DW_CFA_nop count of both FDEs and the call-site rows (start, length, landing pad,
action) where they differ. Usage: sites.py BUILD_ROOT (the --build-root of extract.py, after its st1 build).
"""
import glob
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("dexreg_extract", HERE / "extract.py")
E = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(E)
PACKET = "RE-007-node115-dex-registry-st1-cancel-twins"


def nops(cfa):
    return len(cfa) - len(cfa.rstrip(bytes(1)))


def main():
    target = E.unwind.load_target()
    wanted = set(E.wanted_starts(target))
    rows = json.loads((E.WI / PACKET / "records.json").read_text(encoding="utf-8"))["records"]
    blobs = [Path(p).read_bytes() for p in sorted(glob.glob(str(Path(sys.argv[1]) / PACKET / "*.o")))]
    for row in rows:
        start = row["start"]
        if start not in wanted:
            continue
        size = row["end"] - start
        node = target.frame(start)
        for blob in blobs:
            obj = E.unwind.Object(blob)
            hit = None
            for names, shndx, offset, length in obj.functions():
                body, masks = obj.body(shndx, offset, length) if length == size else (None, None)
                if body is not None and E.unwind.same_code(body, masks, target.body(start, size)):
                    hit = obj.frame(shndx, offset)
                    break
            if hit:
                break
        if not hit:
            print(hex(start), "no compiled function with equal code")
            continue
        sites = [(a, b) for a, b in zip(node["sites"], hit["sites"]) if a != b]
        print(hex(start), row["symbol"], "size", size, "nops node/compiled", nops(node["cfa"]), nops(hit["cfa"]),
              "program equal without nops", node["cfa"].rstrip(bytes(1)) == hit["cfa"].rstrip(bytes(1)))
        print("   call sites (node, compiled) that differ:", sites or "none",
              "rows", len(node["sites"]), len(hit["sites"]))


if __name__ == "__main__":
    main()
