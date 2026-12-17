#!/usr/bin/env python3
"""Independent model of the #115 slot 32 `vtg` collector tree.

Written from the rules in README.md, not from the emulator: `slot32_tree`
and `value_tree` build the native collector tree (None = absent child,
bytearray = leaf bytes, list = branch) that verify.py compares with the tree
the target bytes build. Reduction, the MessagePack preimage and BLAKE3 come
from RE-009-node115-hash-signature-tracker-root/reference.py, loaded by path
and pinned by SHA-256. Pure Python; run alone it prints the oracle lines.
"""

import hashlib
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE_PATH = HERE.parent / "RE-009-node115-hash-signature-tracker-root" / "reference.py"
BASE_SHA256 = "a506be29cff87c47c46eb315dcb0b14bd8610af6aa59872c15b089674e147be6"


def _load_base():
    data = BASE_PATH.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != BASE_SHA256:
        raise AssertionError("pinned reference changed: %s" % digest)
    spec = importlib.util.spec_from_file_location("signature_tracker_reference", BASE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = _load_base()
blake3, encode, reduce = BASE.blake3, BASE.encode, BASE.reduce


def q(n):
    return n.to_bytes(8, "little")


def name_leaf(name):
    """0x141b610 -> 0x141a8c0: LE64 byte length, then the UTF-8 bytes."""
    return bytearray(q(len(name)) + name)


def records_tree(count):
    """[32,2]: the records map node after 0x4da1ba0 handed over `count`
    records whose Option at +0x00 is None and whose +0xf0 map is empty."""
    node = [None, None, None]
    if count:
        # [0]: zero-sized keys; the first key creates the leaf (0x1419df0),
        # 0x4d3f7f0 appends nothing.
        node[0] = bytearray()
        # [1]: record branch (0x534b800); per record 0x534b990 visits the Option
        # into child 0 (two children, None writes LE64(1) into its child 1) and
        # the map into child 1 (three children, only the count leaf for an
        # empty map).
        option = [None, bytearray(q(1) * count)]
        inner = [None, None, bytearray(q(0) * count)]
        node[1] = [option, inner]
    node[2] = bytearray(q(count))
    return node


def slot32_tree(name, count):
    """[32]: name leaf, empty zero-width branch, records map."""
    return [name_leaf(name), [], records_tree(count)]


def set_tree(keys):
    """One set of the 0x40-byte map value: key bytes, zero-sized values, count."""
    node = [None, None, None]
    if keys:
        node[0] = bytearray(b"".join(keys))
        node[1] = bytearray()
    node[2] = bytearray(q(len(keys)))
    return node


def value_tree(keys32, keys20):
    """0x534b640: set at +0x00 (32-byte keys) into child 0, set at +0x20
    (20-byte keys) into child 1."""
    return [set_tree(keys32), set_tree(keys20)]


def digest_lines(tree):
    node = reduce(tree)
    preimage = encode(node)
    return preimage.hex(), blake3(preimage).hex()


NAMES = (b"", b"vtg", "验证".encode())
COUNTS = (0, 1, 2, 3, 35)


def key(seed, width):
    return bytes((seed * 29 + i * 13 + 1) & 0xFF for i in range(width))


VALUE_CASES = ((0, 0), (1, 0), (0, 1), (2, 3), (11, 12), (12, 2))


def value_keys(n32, n20):
    return [key(i, 32) for i in range(n32)], [key(100 + i, 20) for i in range(n20)]


def oracle_lines():
    lines = []
    for name in NAMES:
        for count in COUNTS:
            preimage, root = digest_lines(slot32_tree(name, count))
            lines.append("\t".join(("slot32", name.hex() or "-", str(count), preimage, root)))
    for n32, n20 in VALUE_CASES:
        keys32, keys20 = value_keys(n32, n20)
        preimage, root = digest_lines(value_tree(keys32, keys20))
        lines.append("\t".join(("value", str(n32), str(n20), preimage, root)))
    return lines


if __name__ == "__main__":
    BASE.self_test()
    print("\n".join(oracle_lines()))
