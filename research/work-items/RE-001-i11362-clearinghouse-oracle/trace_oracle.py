"""Exercise the six oracle map copies reached from the clearinghouse vector."""

import argparse
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile
from unittest.mock import patch

from oracle_cases import ITEMS, SHAPES, WORDS, build

HERE = Path(__file__).resolve().parent
ROOT = ITEMS.parents[1]
SPEC = importlib.util.spec_from_file_location(
    "clearinghouse_owner", ITEMS / "RE-001-i11362-clearinghouse-clone/verify.py"
)
owner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owner)
check, sha = owner.check, owner.sha
x = owner.x
TREE = 1 << 63
ORACLE = 0x148
LOOP, WRITE, PRICE = 0x5B46410, 0x5180A30, 0x517F270

# Offset within the 0x510-byte row, row size, tree root allocation,
# queue call and child, subtree call and child, writer call and argument.
MAPS = (
    (0x1F8, 56, 728, 0x5B468A2, 0x58383C0, 0x5B4688C, 0x5237BC0, 0x5180BFA, x.RSI),
    (0x238, 56, 728, 0x5B4696A, 0x5846B10, 0x5B46957, 0x522B810, 0x5180C89, x.RSI),
    (0x258, 16, 288, 0x5B46A35, 0x5850CA0, 0x5B46A22, 0x52165B0, 0x5180CA8, x.RDX),
    (0x278, 16, 288, 0x5B46B00, 0x5835320, 0x5B46AED, 0x52194A0, 0x5180CCE, x.RCX),
    (0x298, 16, 288, 0x5B46BCB, 0x5835320, 0x5B46BB8, 0x52194A0, 0x5180CF4, x.RCX),
    (0x2B8, 48, 640, 0x5B46C96, 0x5852C50, 0x5B46C83, 0x522DD50, 0x5180D16, x.RDX),
)
CLONE_SITES = {pc for row in MAPS for pc in (row[3], row[5])}
WRITE_SITES = {row[7]: row[8] for row in MAPS}
WRITE_SITES.update({0x5180AD9: x.RDX, 0x5180B1D: x.RSI, 0x5180B5E: x.RSI, 0x5180C42: x.RSI})


def key_sites(image):
    for pc, key in (
        (0x5180AB0, b"pxs2"), (0x5180AF0, b"err_dur_guard"), (0x5180B34, b"ror"),
        (0x5180B75, b"msoe"), (0x5180BCD, b"e"),
        (0x5180C15, b"g"), (0x5180C5C, b"lmpe"), (0x520CB4E, b"psro"),
        (0x5180CBF, b"pmpo"), (0x5180CE5, b"pmep"), (0x520D3EE, b"mpcg"),
    ):
        op = owner.site(image, pc, 7)
        register = 0x05 if key in (b"psro", b"mpcg") else 0x15 if key in (b"pmpo", b"pmep") else 0x35
        check(op[:3] == bytes((0x48, 0x8D, register)), f"key address {pc:#x}")
        addr = pc + 7 + struct.unpack_from("<i", op, 3)[0]
        check(owner.site(image, addr, len(key)) == key, f"key {pc:#x}")
        # The two price keys use the same helper with an immediate length.
        size_at = 0x520BD61 if key in (b"pmpo", b"pmep") else pc + 7
        check(owner.site(image, size_at, 5) == b"\xba" + struct.pack("<I", len(key)), "key length")


class Trace(owner.Trace):
    def __init__(self, image, loaded, changes=None):
        super().__init__(image, loaded, changes)
        self.cursor, self.index, self.branches, self.write_rows, self.writes = [], [], [], [], []
        self.in_cls = False
        self.maps, self.triples, self.writer, self.prices, self.omitted = [], [], [], [], []

    def step(self, ins):
        pc = ins.va
        if pc in CLONE_SITES:
            check(ins.op == "call", "map call")
            self.maps.append((pc, ins.target, self.regs[x.RSI]))
        elif pc == LOOP:
            self.triples.append(self.regs[x.R14])
        elif self.in_cls:
            if pc == WRITE:
                self.writer.append((pc, self.regs[x.RSI]))
            if pc in WRITE_SITES:
                self.writer.append((pc, self.regs[WRITE_SITES[pc]]))
            if pc == PRICE:
                self.prices.append(self.regs[x.RSI])
            if pc == 0x517F2F7:
                self.omitted.append(self.regs[x.RBP] & 255)
        return super().step(ins)


def rows(base):
    return [base + i * owner.STRIDE for i in range(len(SHAPES))]


def validate(w, base, storage):
    owned = set()

    def own(ptr, size):
        check(ptr not in owned and storage.get(ptr) == size, "aliased or mis-sized oracle storage")
        owned.add(ptr)

    for row, count in zip(rows(base), SHAPES, strict=True):
        data = w.q(row + ORACLE + 8)
        check(w.q(row + ORACLE + 16) == 2, "price count")
        own(data, 192)
        for i, timestamp in enumerate(WORDS):
            actual = struct.unpack("<QQIII", w.b(data + 32 * i, 28))
            check(actual == (100 + i, 300 + i, *timestamp), "price or timestamp")
        for off, width, size, *_ in MAPS:
            tag, p, height, length = struct.unpack("<4Q", w.b(row + off, 32))
            check(tag == (TREE if count == 65 else count) and length == count, "map shape")
            check(height == int(count == 65), "ring head or tree height")
            if count:
                own(p, size if count == 65 else count * width)
    return owned


def route(w, base):
    triples, paths = [], []
    for row, count in zip(rows(base), SHAPES, strict=True):
        ptr = w.q(row + ORACLE + 8)
        triples.extend((ptr, ptr + 96))
        for off, _, _, queue, copy, tree, subtree, *_ in MAPS:
            if count == 65:
                paths.append((tree, subtree, w.q(row + off + 8)))
            else:
                paths.append((queue, copy, row + off))
    check(w.triples == triples, "three-price loop")
    check(w.maps == paths, "map source or child")


def write(w, src, result, forbidden, expected):
    w.memory.put_bytes(src, w.b(result, 24))
    base = w.q(result + 8)
    w.write_rows.clear()
    w.writes.clear()
    w.writer.clear()
    w.prices.clear()
    w.omitted.clear()
    read = w.memory.bytes_at
    block = owner.guarded_reader(read, forbidden)
    with patch.object(w.memory, "bytes_at", lambda p, n: (block if w.in_cls else read)(p, n)):
        data = w.file()
    check(data == expected, "named checkpoint mismatch")
    args, prices = [], []
    for row in rows(base):
        base_oracle = row + ORACLE
        args.extend(((WRITE, base_oracle), (0x5180AD9, base_oracle),
                     (0x5180B1D, base_oracle + 0x190), (0x5180B5E, base_oracle + 0x18),
                     (MAPS[0][7], row + MAPS[0][0]), (0x5180C42, base_oracle + 0xD0)))
        args.extend((m[7], row + m[0]) for m in MAPS[1:])
        ptr = w.q(row + ORACLE + 8)
        prices.extend(ptr + 32 * i for i in range(6))
    check(w.writer == args, "named map arguments")
    check(w.prices == prices and w.omitted == [1, 1, 0, 0, 0, 1] * 4, "price writer")
    return data


def model(image, inputs):
    key_sites(image)
    offset = owner.edges(image)
    loaded = owner.o.live.Loaded(image, inputs["explicit"])
    w = Trace(image, loaded)
    src = w.S + offset
    ptr = w.q(src + 8)
    result = w.zero(24)
    before = dict(w.live)
    hashes = {p: sha(w.b(p, n)) for p, n in before.items()}
    w.call(owner.CLONE, (result, src))
    route(w, ptr)
    check(w.cursor == rows(ptr) and w.index == list(range(4)), "vector copy")
    check(all(w.live.get(p) == n and sha(w.b(p, n)) == hashes[p] for p, n in before.items()), "source changed")
    copied = w.q(result + 8)
    sizes = {p: n for p, n in w.live.items() if p not in before}
    check(len(sizes) == 195 and sizes[copied] == 4 * owner.STRIDE, "allocation count")
    owners = validate(w, copied, sizes)
    check(len(owners) == 22, "price and map owners")
    canonical = inputs["canonical"]
    write(w, src, result, before, canonical)
    print("four rows, eight price triples, 40 writer arguments, 24 map copies, 195 fresh blocks, 22 oracle owners")

    # The source has identical prices in all four rows. A shared pointer
    # preserves the entire file, so this requires an ownership check.
    at = copied + ORACLE + 8
    save = w.q(at)
    w.words(at, w.q(at + owner.STRIDE))
    write(w, src, result, before, canonical)
    try:
        validate(w, copied, sizes)
    except ValueError as error:
        check(str(error) == "aliased or mis-sized oracle storage", error)
    else:
        raise ValueError("sibling alias accepted")
    w.words(at, save)
    check(validate(w, copied, sizes) == owners, "owner restoration")

    # Exchange the two entire tree headers. Their helper pairs are the same.
    a = rows(copied)[3] + 0x278
    old_a, old_b = w.b(a, 32), w.b(a + 32, 32)
    w.memory.put_bytes(a, old_b + old_a)
    check(validate(w, copied, sizes) == owners, "swapped storage")
    write(w, src, result, before, inputs["swapped"])
    w.memory.put_bytes(a, old_a + old_b)
    write(w, src, result, before, canonical)
    print("equal-price sibling alias rejected, both 65-entry map headers swapped and restored")

    # Redirect only the model's third nanosecond load to the second value.
    check(owner.site(image, 0x5B46441, 4) == bytes.fromhex("418b5658"), "clock load")
    bad = Trace(image, loaded, {0x5B46444: 0x38})
    out = bad.zero(24)
    original = set(bad.live)
    bad.call(owner.CLONE, (out, bad.S + offset))
    route(bad, bad.q(bad.S + offset + 8))
    fresh = {p: n for p, n in bad.live.items() if p not in original}
    try:
        validate(bad, bad.q(out + 8), fresh)
    except ValueError as error:
        check(str(error) == "price or timestamp", error)
    else:
        raise ValueError("wrong timestamp accepted")
    print("wrong third nanosecond load rejected")


def examples():
    _, _, base, _ = owner.make()
    data = {"explicit": build(base, SHAPES, True), "canonical": build(base, SHAPES, False),
            "swapped": build(base, SHAPES, False, swapped=True)}
    for name, raw in data.items():
        print(name, len(raw), sha(raw))
    return data


DIGESTS = {
    "explicit": "2b38ffa6e5b9bcaa0113d754011bff92023269abcd39a6e97dd959499ae08d25",
    "canonical": "097e252102d3101a86a1fd39ebb10d1bd6c7ea8c442b36e3bb8a708202d8da90",
    "swapped": "82265cb1c3adb9575e1141465c0d62fa42f87ef46869158efe2f93a23566d968",
}


def native(inputs):
    manifest = ROOT / "src/node115-abci/Cargo.toml"
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        deps = tmp / "target/debug"
        for key, raw in inputs.items():
            (tmp / (key + ".rmp")).write_bytes(raw)
        subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--manifest-path",
                        manifest, "--target-dir", tmp / "target"], cwd=tmp, check=True)
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--diagnostic-width=160",
                        HERE / "named_oracle.rs", "--extern", f"node115_abci={deps}/libnode115_abci.rlib",
                        "-L", f"dependency={deps}/deps", "-o", "check"], cwd=tmp, check=True)
        subprocess.run(["./check"], cwd=tmp, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true", help="run only the Rust codec, no node input")
    opts = parser.parse_args()
    data = examples()
    check({k: sha(v) for k, v in data.items()} == DIGESTS, "fixture digests")
    if opts.native:
        native(data)
    else:
        model(x.load_image(expected=owner.SHA), data)


if __name__ == "__main__":
    main()
