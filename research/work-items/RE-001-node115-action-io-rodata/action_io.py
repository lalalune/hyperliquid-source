"""Compare the Action u8 reader and four serializer switch sections on #115."""
import argparse
from collections import Counter
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require
FAMILY = "action-io"
BUILDS = ["spot", "stream", "u8"]
TARGETS = {
    0x6095dc: (0x2bcbbf0, 10613, "spot"),
    0x60974c: (0x2bce570, 10613, "spot"),
    0x609d90: (0x2bd8480, 9011, "u8"),
    0x799f5c: (0x36b1600, 10621, "stream"),
    0x79a0cc: (0x36b3f80, 10621, "stream"),
}


def cross_check(results, out, node):
    """Require a second build from the tagged serde implementation for both twins."""
    folder = out / "rmp/x86_64-unknown-linux-gnu/release/deps"
    candidates = []
    for obj in tables.objects.load(sorted(folder.glob("*.rcgu.o.rcgu.o"))):
        for _, (name, _, _, sec, value, length) in obj.funcs:
            if value or length != 10621 or length != obj.secs[sec][4]:
                continue
            if "re005_action_serialize" not in name or "Serialize" not in name:
                continue
            fields = obj.rela(sec)
            for ro in {obj.syms[s][3] for _, kind, s, _ in fields if kind == 2}:
                if (0 < ro < len(obj.secs) and obj.secs[ro][0].startswith(".rodata.")
                        and obj.secs[ro][4] == 368 and obj.rela(ro)):
                    candidates.append((obj, sec, ro, fields, name))
    (obj, sec, ro, fields, name), = candidates
    print("serde cross-check", re.sub(r"17h[0-9a-f]{16}E$", "", name))
    for a in (0x799f5c, 0x79a0cc):
        row, data = results[a]
        require(tables.digest(obj.body(sec)) == row["input_sha256"], "serde body")
        require(tables.place(obj, sec, ro, fields, TARGETS[a][0], node)
                == (a, data, row["refs"], 0), "serde table")
        print(hex(a), "serde agrees on 92 cells", tables.digest(data))


def verify(results, out):
    require(results.keys() == TARGETS.keys(), "incomplete Action group")
    node = tables.scan.Node()
    registry = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")
    code = {x["start"]: x for x in registry["windows"] if x["target"] == "node115"}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    offsets, calls = {}, {}
    for a, (f, n, build) in TARGETS.items():
        row, data = results[a]
        require((row["consumer"], row["length"], row["build"]) == (hex(f), n, build)
                and row["component"] == "action-wire" and row["dependency"] is None,
                "consumer identity")
        entry = code[f]
        src = entry["source"]
        blob = (tables.ROOT / src["path"]).read_bytes()
        if src["encoding"] == "hex":
            blob = bytes.fromhex(blob.decode("ascii"))
        off = src.get("offset", 0)
        require(entry["end"] == f+n and src.get("length", n) == n and
                tables.digest(blob[off:off+n]) == src["body_sha256"] == row["input_sha256"],
                "registered unlinked body")
        row["symbol"] = re.sub(r"17h[0-9a-f]{16}E$", "", row["symbol"])
        bases, local = variants.offsets(row, data)
        require(bases == [0] and len(local) == len(set(local)) == 92, "case set")
        offsets[a] = local
        site, = row["refs"]
        lea = site[0]
        if build == "u8":
            require(lea == 248 and node.read(f+lea+7, 9).hex() == "486304814801c8ffe0",
                    "reader dispatch")
        else:
            require(lea == 26 and node.read(f+8, 15).hex() == "482d86000000b914000000480f43c8"
                    and node.read(f+lea+7, 9).hex() == "48630c884801c1ffe1", "writer dispatch")
            calls[a] = {i.address-f: i.address+5+struct.unpack_from("<i", i.bytes, 1)[0]
                        for i in decoder.disasm(node.read(f, n), f)
                        if i.mnemonic == "call" and i.bytes[0] == 0xe8}
            require(len(calls[a]) == 90, "writer calls")
        print(hex(a), hex(f), n, build, "lea", hex(f+lea), "first and last", local[0], local[-1])
    for x, y in ((0x6095dc, 0x60974c), (0x799f5c, 0x79a0cc)):
        require(offsets[x] == offsets[y] and calls[x].keys() == calls[y].keys()
                and all(calls[x][i] != calls[y][i] for i in calls[x]), "writer twins")
        delta = TARGETS[y][0] - TARGETS[x][0] - (y-x)
        require(all(v-u == delta for (u,), (v,) in zip(
            struct.iter_unpack("<i", results[x][1]), struct.iter_unpack("<i", results[y][1]),
            strict=True)), "PC32 placement")
        print(TARGETS[x][2], "twins, all 92 words differ by", delta, "all 90 call targets differ",
              "first", hex(calls[x][254]), hex(calls[y][254]))
    cross_check(results, out, node)
    diff = Counter(i-j for i, j in zip(offsets[0x60974c], offsets[0x799f5c], strict=True))
    require(diff == {0: 68, -7: 8, -8: 16}, "spot layout")
    print("spot minus stream case offsets", sorted(diff.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = BUILDS
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    found = tables.compare(args.out, args.discover)
    results = {a: found[a] for a in TARGETS}
    verify(results, args.out)
    tables.register(results, args.register, family=FAMILY)
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
