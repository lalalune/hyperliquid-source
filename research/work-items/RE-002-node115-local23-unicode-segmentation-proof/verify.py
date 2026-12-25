"""Offline #115 grapheme predicate discrimination. Read files only."""
from hashlib import sha256
from pathlib import Path
import re
import struct

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "2dcdda41af4ee4f4c55ef76c163a98081b025f36"
VENDORS = [
    ("db", "1.13.3", 1618, "089c221918a60e8672ed8eda73d27f195dcc404f91b9e71b57c0b5e348e7aeef"),
    ("l1-block-number-precompile", "1.14.0", 1626, "a27dfe678b927a1112c8ab12e282dbc411d1f6559f17d43f8eab39cec698834f"),
]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def vendor(component, version, count, digest):
    root = Path(f"src/node115-{component}/vendor/unicode-segmentation-{version}")
    tables = (root / "src/tables.rs").read_bytes().replace(b"\r\n", b"\n")
    check(sha256(tables).hexdigest() == digest, "source table hash")
    check("(_, GC_Extend | GC_ZWJ) => NotBreak" in
          (root / "src/grapheme.rs").read_text(encoding="utf8"), "GB9 rule")
    body = tables.decode().split("const grapheme_cat_table:")[1].split("];")[0]
    rows = re.findall(r"\('\\u\{(\w+)\}',\s*'\\u\{(\w+)\}',\s*(GC_\w+)\)", body)
    check(len(rows) == count, "category count")
    end = -1
    values = set()
    lookup = tables.decode().split("const grapheme_cat_lookup:")[1].split("= &[")[1].split("];")[0]
    buckets = [int(n) for n in lookup.split(",") if n.strip()]
    check(f"{count-6}..{count}," in tables.decode(), "fallback slice")
    for row, (lo, hi, tag) in enumerate(rows):
        start, stop = int(lo, 16), int(hi, 16)
        check(end < start <= stop <= 0x10ffff, "category order")
        end = stop
        if tag == "GC_Extend":
            for i in range(start // 128, stop // 128 + 1):
                first, last = (buckets[i:i+2] if i+1 < len(buckets) else (count-6, count-1))
                check(first <= row <= last, "category inaccessible via lookup")
            values.update(range(start, stop + 1))
    return values


def decode(headers, deltas):
    # Upper 11 bits select the first byte. The last index of each block
    # represents its absolute end point, so no delta is read at that index.
    offsets = [x >> 21 for x in headers] + [len(deltas)]
    limits = [x & 0x1fffff for x in headers]
    check(offsets[0] == 0 and limits[-1] > 0x10ffff, "coverage")
    edges = []
    base = 0
    for start, end, limit in zip(offsets, offsets[1:], limits):
        check(start < end <= len(deltas), "offset order")
        for delta in deltas[start:end-1]:
            base += delta
            edges.append(base)
        base = limit
        edges.append(base)
    check(all(a < b for a, b in zip(edges, edges[1:])), "edge order")
    check(edges[0] == 0x300 and edges[-2] <= 0x110000, "bounds")
    return {c for a, b in zip(edges[::2], edges[1::2]) for c in range(a, b)}


def main():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha256(image).hexdigest() == TARGET, "target hash")
    print("RE-002 #3929 node115", TARGET, "base", BASE)
    print("python3 -B research/work-items/RE-002-node115-local23-unicode-segmentation-proof/verify.py")
    shoff, = struct.unpack_from("<Q", image, 40)
    size, count, names = struct.unpack_from("<HHH", image, 58)
    sections = [struct.unpack_from("<IIQQQQ", image, shoff + i*size) for i in range(count)]
    strings = sections[names][4]
    by_name = {image[strings+s[0]:strings+s[0]+64].split(b"\0", 1)[0]: s for s in sections}

    def read(va, length, section=b".text"):
        _, _, _, start, off, span = by_name[section]
        check(start <= va <= start + span - length, "section range")
        p = off + va - start
        return image[p:p+length]

    def rip(end):
        return end + struct.unpack("<i", read(end-4, 4))[0]

    for va, length, expected in [
        (0x5c488e8, 471, "bd6778e378bc0262283ace678e90b34b5f0abedf5260b23371acf210fe9945d0"),
        (0x1682bf0, 249, "0aa8744b7f6a3eff7abb046505ccca387353632e1d170b4fcd3748c46ff00274"),
        (0x167d1f0, 575, "5579239332092df767f6a0c2917ab7a54edfa9cb57c5afdee8b57c8e431d966b"),
    ]:
        actual = sha256(read(va, length)).hexdigest()
        check(actual == expected, "body hash")
        print(f"VA {va:#x}+{length} sha256 {actual}")

    slot = rip(0x5c489b8)
    other = rip(0x5c489c9)
    check(slot == rip(0x167d24a) == 0x64e1ea0 and other == slot+8, "call slots")
    off, length = by_name[b".rela.dyn"][4:]
    links = [(p, kind, dest) for p, kind, dest in
             struct.iter_unpack("<QQq", image[off:off+length]) if p in (slot, other)]
    check(sorted(links) == [(slot, 8, 0x1682bf0), (other, 8, 0x1681aa0)], "relative links")
    check(rip(0x5c489c0) == 0x5c48a4c and rip(0x5c48a58) == 0x5c48dbc, "escape branch")
    print(f"calls 0x5c489b2 0x167d244 -> {slot:#x} RELATIVE 0x1682bf0")
    print(f"0x5c489a6..0x5c489cd {read(0x5c489a6, 39).hex()}")
    print(f"AL!=0 -> 0x5c48a4c -> {rip(0x5c48a58):#x}, AL=0 -> 0x5c489c3 via {other:#x} RELATIVE 0x1681aa0")
    h, d = rip(0x1682c0e), rip(0x1682cbf)
    size = struct.unpack("<I", read(0x1682c84, 4))[0]
    check((h, d, size) == (0x4785e4, 0x46e142, 767), "tables")
    headers = struct.unpack("<33I", read(h, 132, b".rodata"))
    deltas = read(d, size, b".rodata")
    target = decode(headers, deltas)
    check(len(target) == 2232 and target.isdisjoint(range(0xd800, 0xe000)), "scalar set")
    print(f"headers {h:#x} x33 deltas {d:#x} x{size} true={len(target)}")
    sources = []
    for spec in VENDORS:
        source = vendor(*spec)
        sources.append(source)
        extra = sorted(source - target)
        print(spec[1], "GC_Extend", len(source), "target-only", len(target-source),
              "vendor-only", len(extra), " ".join(f"U+{c:04X}" for c in extra))
        check(target <= source and len(extra) == (5 if spec[1] == "1.13.3" else 42)
              and set(range(0x1f3fb, 0x1f400)) <= source-target, "discrimination")
    bad = bytearray(deltas)
    bad[1] += 1
    changed = decode(headers, bad)
    check(changed - target == {0x370} and target < changed, "delta control")
    check(all(not changed <= source for source in sources), "corrupt table accepted")
    print("control delta[1] 112->113 adds U+0370 only: rejected by both subset tests")
    print("PASS")


if __name__ == "__main__":
    main()
