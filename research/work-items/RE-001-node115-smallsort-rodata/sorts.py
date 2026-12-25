"""Compare the sort4_stable and bidirectional_merge switches from the typed build."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

t = variants.tables
require = t.require
TARGETS = {0x7c9d30: (0x4366350, 2019, 5, 23), 0x7c9d94: (0x436b850, 601, 2, 3)}


def audit(results, out):
    reg = t.bp.load_registry(t.ROOT, "research/byte-windows.json")
    entries = {r["start"]: r for r in reg["windows"] if r["target"] == "node115"}
    objects = t.objects.load(sorted((out / "multi").rglob("*.rcgu.o.rcgu.o")))
    objects = {(name, t.digest(o.body(sec))): (o, sec) for o in objects
               for _, (name, _, _, sec, value, n) in o.funcs if not value and n == o.secs[sec][4]}
    for a, (f, n, groups, count) in TARGETS.items():
        row, data = results[a]
        require((row["consumer"], row["length"], row["component"], row["dependency"]) ==
                (hex(f), n, "foundation", "rust-core"), "code owner or extent")
        bases, local = variants.offsets(row, data)
        require(len(local) == len(set(local)) == groups*5 and bases == list(range(0, groups*20, 20))
                and len(row["refs"]) == count, "subtables")
        entry = entries[f]
        src = entry["source"]
        raw = (t.ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"]+n]
        require(src["encoding"] == "binary" and len(raw) == n and
                t.digest(raw) == src["body_sha256"], "source")
        ref = entry["relocations"]
        prior = json.loads((t.ROOT / ref["path"]).read_bytes())
        for key in ref["pointer"]:
            prior = prior[key]
        obj, sec = objects[row["symbol"], row["input_sha256"]]
        body = bytearray(obj.body(sec))
        deltas, bases_in_link = set(), set()
        for (pos, kind, sym, add), r in zip(obj.rela(sec), prior, strict=True):
            require((pos, kind, 4) == (r["offset"], r["kind"], r["width"])
                    and body[pos:pos+4] == bytes(4), "field")
            deltas.add(r["addend"] - add)
            if groups == 5:
                require(kind == 2 and add+4 in bases, "linked code reference")
                bases_in_link.add(struct.unpack_from("<i", raw, pos)[0] + pos - add)
                body[pos:pos+4] = raw[pos:pos+4]
        require(body == raw, "registry source")
        if groups == 5:
            require(len(prior) == 23 and deltas == {44484} and bases_in_link == {-2060460},
                    "one original link base and section addend bias")
        else:
            require(len(prior) == 4 and deltas == {0}, "unplaced merge")
        print(hex(a), hex(f), n, "references", count, "subtable bases", bases,
              "addend bias", sorted(deltas), "source table delta", sorted(bases_in_link))
        for j in range(groups):
            print("local targets", j, local[j*5:j*5+5])
        for j in range(1, groups):
            require(data[j*20:(j+1)*20] != data[:20], "swapped group")
        print("linked", t.digest(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    t.BUILDS = ["multi"]
    t.SOURCE = (HERE / "linked.bin").relative_to(t.ROOT).as_posix()
    t.REPORT = (HERE / "records.json").relative_to(t.ROOT).as_posix()
    found = t.compare(args.out, args.discover)
    results = {a: found[a] for a in TARGETS}
    audit(results, args.out)
    t.register(results, args.register, family="smallsort")
    t.objdump_check.HERE = HERE
    t.objdump_check.main()


if __name__ == "__main__":
    main()
