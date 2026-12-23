"""RE-001 #3929. Place the five 92-way Action dispatch tables of #115."""
import argparse
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require
# Consumer, full length, build, RIP-relative LEA, distinct destinations, placed operands
TARGETS = {
    0x609f00: (0x2bda7c0, 2661, "router", 124, 92, 100),
    0x60a080: (0x2bdb5b0, 865, "multi", 24, 36, 30),
    0x60a360: (0x2bdbaa0, 4293, "inner", 127, 92, 2),
    0x79afb0: (0x36c30f0, 133, "multi", 21, 7, 2),
    0x927b08: (0x55f99b0, 4297, "inner", 107, 92, 48),
}


def compiler_inputs(out):
    for build in tables.BUILDS:
        folder = out / build / "x86_64-unknown-linux-gnu/release/deps"
        for obj in tables.objects.load(sorted(folder.glob("*.rcgu.o.rcgu.o"))):
            for _, (symbol, _, _, sec, value, size) in obj.funcs:
                if not value and size == obj.secs[sec][4]:
                    yield (build, symbol, tables.digest(obj.body(sec))), (obj, sec)


def check_consumers(results, out):
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    code = {e["start"]: e for e in registry["windows"] if e["target"] == "node115"}
    node = tables.scan.Node()
    inputs = dict(compiler_inputs(out))
    offsets = {}
    for a, (f, n, build, lea, unique, count) in TARGETS.items():
        row, data = results[a]
        require((row["consumer"], row["length"], row["build"]) == (hex(f), n, build)
                and row["component"] == "action-dispatch" and not row["dependency"], "owner")
        site, = row["refs"]
        bases, local = variants.offsets(row, data)
        require(site[:2] == [lea, 0] and bases == [0] and len(local) == 92
                and len(set(local)) == unique, "dispatch extent")
        offsets[a] = local
        entry = code[f]
        src = entry["source"]
        obj, sec = inputs[build, row["symbol"], row["input_sha256"]]
        if build == "inner":
            placed = variants.original_body(entry, row, obj, sec, node)
        else:
            # A fully placed hex source must match every byte after restoring
            # only the four-byte operands in this particular object.
            raw = bytes.fromhex((tables.ROOT / src["path"]).read_text())
            require(src["encoding"] == "hex" and not src.get("offset", 0)
                    and entry["end"] == f+n and raw == node.read(f, n)
                    and tables.digest(raw) == src["body_sha256"], "placed code")
            linked = bytearray(obj.body(sec))
            fields = obj.rela(sec)
            for pos, kind, _, _ in fields:
                require(kind in (2, 4, 9) and linked[pos:pos+4] == bytes(4), "field")
                linked[pos:pos+4] = raw[pos:pos+4]
            require(linked == raw, "unaccounted difference")
            placed = len(fields)
            root = HERE.with_name("RE-010-node115-dispatch-switches")
            prior = ("central-layout/table.hex" if build == "router"
                     else f"multisig-layout/{a:x}.hex")
            require(bytes.fromhex((root / prior).read_text()) == data, "prior layout")
        require(placed == count, "code operand count")
        print(hex(a), hex(f), n, build, "LEA", hex(f+lea), "placed", placed,
              "distinct", unique, "first/last", local[0], local[-1],
              "most common", Counter(local).most_common(1))
    delta = Counter(y-x for x, y in zip(offsets[0x60a360], offsets[0x927b08], strict=True))
    require(delta == {-20: 76, 4: 9, -19: 7}, "timed layout")
    print("timed minus direct offsets", sorted(delta.items()))
    for a, local in offsets.items():
        for b, other in offsets.items():
            if a != b:
                require(local != other and results[a][1] != results[b][1], "wrong table")
    print("20 substitutions rejected before and after placement")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["router", "inner", "multi"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    found = tables.compare(args.out, args.discover)
    results = {a: found[a] for a in TARGETS}
    check_consumers(results, args.out)
    tables.register(results, args.register, family="action-router")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
