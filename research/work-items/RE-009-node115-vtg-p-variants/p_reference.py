#!/usr/bin/env python3
"""Independent model of the #115 value P subtree and of slot 32 `vtg`
records that hold P.

Written from the rules in README.md and the arm table arms.tsv (which
verify.py re-derives from the ELF twice: by a static walk of the arm
instructions and by interpreting the dispatch), not from the emulator. A
tree is None (absent child), bytearray (leaf bytes) or list (branch).
Reduction, the MessagePack preimage and BLAKE3 come from
RE-009-node115-hash-signature-tracker-root/reference.py through
vtg_reference.py (both pinned). Run alone it prints the oracle lines.
"""

import hashlib
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
VTG_PATH = HERE.parent / "RE-009-node115-vtg-record-root" / "vtg_reference.py"
VTG_SHA256 = "4f9aceca82c19f29eb40493020e283061ccc8ed315068c5f359be0d8b56e1bf3"
CHILDREN, DISC_CHILD = 156, 155
TAG_BASE, DATAFUL, NONE_TAG = 0x14, 0x4D, 0x86
LEAF_KINDS = {"u8": 1, "u64": 8, "raw8": 8, "raw4": 4, "addr20": 20}
MAPPED = set(LEAF_KINDS) | {"tagged4"}


def _load_vtg():
    data = VTG_PATH.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != VTG_SHA256:
        raise AssertionError("pinned vtg reference changed: %s" % digest)
    spec = importlib.util.spec_from_file_location("vtg_reference", VTG_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VTG = _load_vtg()
BASE = VTG.BASE
q, name_leaf = VTG.q, VTG.name_leaf


class Unmapped(Exception):
    pass


def load_arms(path=HERE / "arms.tsv"):
    """variant -> [(child, offset, kind, width)] from arms.tsv."""
    arms = {}
    for line in path.read_text().splitlines()[1:]:
        cols = line.split("\t")
        fields = []
        if cols[5] != "-":
            for spec in cols[5].split(" "):
                child, rest = spec.split("@+")
                offset, _, kind, width = rest.split(":")
                fields.append((int(child, 16), int(offset, 16), kind, int(width, 16)))
        arms[int(cols[0], 16)] = fields
    return arms


ARMS = load_arms()


def mapped(variant):
    return variant != DATAFUL and all(kind in MAPPED for _, _, kind, _ in ARMS[variant])


def layout(variant):
    return [(offset, width) for _, offset, _, width in ARMS[variant]]


def variant_of(image):
    """Dispatch rule of 0x4719570: qword at +0 minus 0x14, or 0x4d below 0x14."""
    tag = int.from_bytes(image[0:8], "little")
    return tag - TAG_BASE if tag >= TAG_BASE else DATAFUL


def put_p(node, image):
    """Visit one P image into a 156-child node (list), in place."""
    variant = variant_of(image)
    for child, offset, kind, width in ARMS[variant]:
        data = bytes(image[offset:offset + width])
        if kind in LEAF_KINDS:
            assert width == LEAF_KINDS[kind]
            node[child] = (node[child] or bytearray()) + data
        elif kind == "tagged4":
            # 0x15b3fd0: two children, the four bytes and LE64(0).
            sub = node[child] if node[child] is not None else [None, None]
            sub[0] = (sub[0] or bytearray()) + data
            sub[1] = (sub[1] or bytearray()) + q(0)
            node[child] = sub
        else:
            raise Unmapped("variant %#x field %#x" % (variant, child))
    node[DISC_CHILD] = (node[DISC_CHILD] or bytearray()) + q(variant)


def p_tree(images):
    node = [None] * CHILDREN
    for image in images:
        put_p(node, image)
    return node


def is_none(option):
    return int.from_bytes(option[0:4], "little") == NONE_TAG


def put_set(value_node, which, keys):
    node = value_node[which] if value_node[which] is not None else [None, None, None]
    if keys:
        node[0] = (node[0] or bytearray()) + b"".join(keys)
        node[1] = node[1] or bytearray()
    node[2] = (node[2] or bytearray()) + q(len(keys))
    value_node[which] = node


def records_tree(records):
    """[32,2] for records [(option image, [(key image, keys32, keys20)])] in
    hand-over order."""
    node = [None, None, None]
    if records:
        node[0] = bytearray()
        option, inner = [None, None], [None, None, None]
        for image, entries in records:
            if is_none(image):
                option[1] = (option[1] or bytearray()) + q(1)
            else:
                option[0] = option[0] if option[0] is not None else [None] * CHILDREN
                put_p(option[0], image)
                option[1] = (option[1] or bytearray()) + q(0)
            for key, _, _ in entries:
                inner[0] = inner[0] if inner[0] is not None else [None] * CHILDREN
                put_p(inner[0], key)
            for _, keys32, keys20 in entries:
                inner[1] = inner[1] if inner[1] is not None else [None, None]
                put_set(inner[1], 0, keys32)
                put_set(inner[1], 1, keys20)
            inner[2] = (inner[2] or bytearray()) + q(len(entries))
        node[1] = [option, inner]
    node[2] = bytearray(q(len(records)))
    return node


def slot32_tree(name, records):
    return [name_leaf(name), [], records_tree(records)]


# -- deterministic fixtures shared with the Rust test -------------------------

def field_bytes(variant, index, width, seed=0):
    return bytes((variant * 31 + index * 17 + seed * 101 + i * 13 + 5) & 0xFF for i in range(width))


def p_spec(variant, seed=0):
    """(variant, [field bytes]) of the fixture value."""
    return variant, [field_bytes(variant, i, w, seed) for i, (_, w) in enumerate(layout(variant))]


def p_bytes(spec, filler=0):
    """P image of a spec; the filler pattern is never read."""
    variant, fields = spec
    data = bytearray((filler * 41 + i * 7 + 3) & 0xFF for i in range(0xF0))
    data[0:8] = (TAG_BASE + variant).to_bytes(8, "little")
    for (offset, width), value in zip(layout(variant), fields):
        data[offset:offset + width] = value
    return bytes(data)


def none_bytes(filler=0):
    data = bytearray((filler * 41 + i * 7 + 3) & 0xFF for i in range(0xF0))
    data[0:4] = NONE_TAG.to_bytes(4, "little")
    return bytes(data)


def entry_keys(record, entry, n32, n20):
    seed = 16 * record + 4 * entry
    return ([VTG.key(seed + i, 32) for i in range(n32)],
            [VTG.key(100 + seed + i, 20) for i in range(n20)])


def spec_text(spec):
    variant, fields = spec
    return "%02x:%s" % (variant, ",".join(f.hex() for f in fields))


def mapped_variants():
    return [v for v in sorted(ARMS) if mapped(v)]


# Accumulation cases: several values into one P node, in visit order.
ACCUMULATIONS = (
    ((0x09, 0), (0x09, 1)),
    ((0x19, 0), (0x01, 0), (0x19, 2)),
    ((0x31, 0), (0x31, 1), (0x12, 0), (0x21, 0)),
    ((0x37, 0), (0x6C, 0), (0x0D, 0), (0x37, 3)),
)
# Slot 32 cases: records as (option, [(key spec, n32, n20)]) where option is
# None or (variant, seed).
SLOT32_CASES = (
    ("vtg", [((0x09, 0), [])]),
    ("vtg", [((0x19, 0), []), (None, []), ((0x31, 1), [])]),
    ("", [(None, [((0x01, 0), 0, 0)])]),
    ("vtg", [((0x3D, 0), [((0x25, 0), 2, 1), ((0x12, 0), 0, 0)]), (None, [((0x25, 1), 1, 3)])]),
    ("验证", [((0x12, 0), []), ((0x28, 0), [((0x6C, 0), 0, 2)]), ((0x09, 2), []), (None, [])]),
)


def slot32_records(case):
    """Records [(option image, [(key image, keys32, keys20)])] of one case."""
    _, records = case
    out = []
    for r, (option, entries) in enumerate(records):
        image = none_bytes(r) if option is None else p_bytes(p_spec(*option), r)
        rows = []
        for e, (key, n32, n20) in enumerate(entries):
            keys32, keys20 = entry_keys(r, e, n32, n20)
            rows.append((p_bytes(p_spec(*key), 7 + e), keys32, keys20))
        out.append((image, rows))
    return out


def case_text(case):
    name, records = case
    parts = []
    for r, (option, entries) in enumerate(records):
        head = "-" if option is None else spec_text(p_spec(*option))
        tail = "&".join("%s@%d.%d" % (spec_text(p_spec(*key)), n32, n20) for key, n32, n20 in entries)
        parts.append(head + "/" + tail)
    return name.encode().hex() or "-", "|".join(parts)


def digest_lines(tree):
    return VTG.digest_lines(tree)


def oracle_lines():
    lines = []
    for variant in mapped_variants():
        spec = p_spec(variant)
        lines.append("\t".join(("p", spec_text(spec)) + digest_lines(p_tree([p_bytes(spec)]))))
    for case in ACCUMULATIONS:
        specs = [p_spec(v, s) for v, s in case]
        lines.append("\t".join(("p", ";".join(spec_text(s) for s in specs))
                               + digest_lines(p_tree([p_bytes(s) for s in specs]))))
    for case in SLOT32_CASES:
        tree = slot32_tree(case[0].encode(), slot32_records(case))
        lines.append("\t".join(("slot32",) + case_text(case) + digest_lines(tree)))
    return lines


if __name__ == "__main__":
    BASE.self_test()
    print("\n".join(oracle_lines()))
