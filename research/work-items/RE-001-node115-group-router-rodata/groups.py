"""RE-001 #3929. Place the 92 Action group selector entries of node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

t = variants.tables
require = t.require
TABLE, START = 0x60a1f0, 0x2bdb920


def check(out, results):
    row, data = results[TABLE]
    require((row["consumer"], row["length"], row["component"], row["dependency"]) ==
            (hex(START), 374, "action-dispatch", None), "registered consumer")
    p = t.ROOT / "research/work-items/RE-010-node115-dispatch-low-group-router"
    g = runpy.run_path(str(p / "verify.py"))
    bases, local = variants.offsets(row, data)
    require(bases == [0] and local == g["arm_offsets"](), "prior arm walk")
    require(len(set(local)) == 19 and Counter(local).most_common(2) == [(65, 67), (83, 7)],
            "shared returns")
    print(hex(TABLE), "LEA", hex(START+20), row["refs"], "19 destinations",
          "first, nested, last", local[0], local[52], local[91])
    with (out / "group/release/groups").open("rb") as fh:
        record, raw = g["extract"](g["ELFFile"](fh))
    old = bytes.fromhex((p / "rebuilt.hex").read_text())
    prior, = json.loads((p / "records.json").read_bytes())["records"]
    reg = t.bp.load_registry(t.ROOT, "research/byte-windows.json")
    entry, = [x for x in reg["windows"] if x["target"] == "node115" and x["start"] == START]
    src = entry["source"]
    require(t.ROOT / src["path"] == p / "rebuilt.hex" and src["encoding"] == "hex"
            and t.digest(old) == src["body_sha256"] == prior["source_body_sha256"], "prior body")
    g["validate"](old, prior["compiled_start"], prior["relocations"], "compiled")
    diff = [i for i, (x, y) in enumerate(zip(old, raw, strict=True)) if x != y]
    require(set(diff) <= {i for pos, _, _ in g["FIELDS"] for i in range(pos, pos+4)},
            "unexpected release difference")
    print("old vs fresh linked code differences", diff)
    for label, build in (("prior", prior), ("fresh", record)):
        f = build["compiled_start"]
        a = build["relocations"][0]["compiled_destination"]
        delta = START - f - TABLE + a
        before = bytes.fromhex(build["compiled_table_hex"])
        require(all(y-x == delta for x, y in zip(struct.unpack("<92i", before),
                                                  struct.unpack("<92i", data), strict=True)),
                "wrong link shift")
        print(label, hex(f), hex(a), "all 92 words add", delta)
    print("local destinations", local)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    t.BUILDS = ["group"]
    t.SOURCE = (HERE / "linked.bin").relative_to(t.ROOT).as_posix()
    t.REPORT = (HERE / "records.json").relative_to(t.ROOT).as_posix()
    results = {TABLE: t.compare(args.out, args.discover)[TABLE]}
    check(args.out, results)
    t.register(results, args.register, family="group-router")
    t.objdump_check.HERE = HERE
    t.objdump_check.main()


if __name__ == "__main__":
    main()
