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
STRING_WIDTH = 0x18          # capacity, pointer, length in P
# Option kinds (0x41ae280): payload kind, and the image layout that verify.py
# derives from each visitor: the None rule, the payload offset and the size.
OPTION_KINDS = {"opt_u8": "u8", "opt_u64": "u64", "opt_raw8": "raw8", "opt_raw4": "raw4", "opt_string": "string"}
# A rule `eqN:v` / `neN:v` means: None when the N-bit word at +0 equals / is not v.
OPTION_LAYOUT = {
    "opt_u8": ("eq8:0x2", 0, 1),                          # Some is the byte itself
    "opt_u64": ("ne32:0x1", 8, 0x10),                     # dword tag 1, qword at +8
    "opt_raw8": ("eq64:0x0", 0, 8),                       # Some is the nonzero qword
    "opt_raw4": ("ne32:0x1", 4, 8),                       # dword tag 1, dword at +4
    "opt_string": ("eq64:0x8000000000000000", 0, 0x18),   # capacity niche
}
SOME, NONE = 1, 0            # LE64 into child 1 of an option branch
# Map kinds (0x451d0a0 -> 0x3c67a00, 0x451d140 -> 0x3c56810, 0x451d1a0 ->
# 0x3c5f2f0, all -> 0x41adc70): a ring (capacity, pointer, head, length) of
# 0x30-byte (key, value) entries, or a tree; (key kind, value kind).
MAP_KINDS = {"map_str_str": ("string", "string"), "map_str_optstr": ("string", "opt_string")}
MAP_SIZE, MAP_ENTRY, MAP_VALUE = 0x20, 0x30, 0x18
MAPPED = set(LEAF_KINDS) | {"tagged4", "string"} | set(OPTION_KINDS) | set(MAP_KINDS)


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


def payload(kind, value):
    """Bytes a payload of a leaf or string kind appends to its leaf."""
    if kind == "string":
        return q(len(value)) + value
    assert len(value) == LEAF_KINDS[kind]
    return value


def put_option(node, child, kind, value):
    """Option visitor -> 0x41ae280: a branch of two; Some appends the payload
    to child 0, then LE64(1) or LE64(0) goes to child 1."""
    sub = node[child] if node[child] is not None else [None, None]
    if value is not None:
        sub[0] = (sub[0] or bytearray()) + payload(OPTION_KINDS[kind], value)
    sub[1] = (sub[1] or bytearray()) + q(NONE if value is None else SOME)
    node[child] = sub


def put_p(node, spec):
    """Visit one P value (variant, [field values]) into a 156-child node
    (list), in place. An option field's value is None or its payload."""
    variant, values = spec
    fields = ARMS[variant]
    assert len(fields) == len(values)
    for (child, _, kind, width), value in zip(fields, values):
        if kind in MAP_KINDS:
            # Map visitor -> 0x41adc70: every key into child 0, every value
            # into child 1 (both created by the first entry), LE64(count) into
            # 2. Option values make child 1 the option's branch of two.
            assert width == MAP_SIZE
            sub = node[child] if node[child] is not None else [None, None, None]
            key_kind, value_kind = MAP_KINDS[kind]
            for key, _ in value:
                sub[0] = (sub[0] or bytearray()) + payload(key_kind, key)
            for _, item in value:
                if value_kind in OPTION_KINDS:
                    put_option(sub, 1, value_kind, item)
                else:
                    sub[1] = (sub[1] or bytearray()) + payload(value_kind, item)
            sub[2] = (sub[2] or bytearray()) + q(len(value))
            node[child] = sub
        elif kind in OPTION_KINDS:
            # Option visitor -> 0x41ae280: a branch of two; Some appends the
            # payload to child 0, then LE64(1) or LE64(0) goes to child 1.
            assert width == OPTION_LAYOUT[kind][2]
            put_option(node, child, kind, value)
        elif kind in LEAF_KINDS:
            assert width == LEAF_KINDS[kind] == len(value)
            node[child] = (node[child] or bytearray()) + value
        elif kind == "tagged4":
            # 0x15b3fd0: two children, the four bytes and LE64(0).
            assert width == len(value) == 4
            sub = node[child] if node[child] is not None else [None, None]
            sub[0] = (sub[0] or bytearray()) + value
            sub[1] = (sub[1] or bytearray()) + q(0)
            node[child] = sub
        elif kind == "string":
            # 0x459c980 -> 0x141a8c0: LE64 length, then the bytes.
            assert width == STRING_WIDTH
            node[child] = (node[child] or bytearray()) + q(len(value)) + value
        else:
            raise Unmapped("variant %#x field %#x" % (variant, child))
    node[DISC_CHILD] = (node[DISC_CHILD] or bytearray()) + q(variant)


def p_tree(specs):
    node = [None] * CHILDREN
    for spec in specs:
        put_p(node, spec)
    return node


def put_set(value_node, which, keys):
    node = value_node[which] if value_node[which] is not None else [None, None, None]
    if keys:
        node[0] = (node[0] or bytearray()) + b"".join(keys)
        node[1] = node[1] or bytearray()
    node[2] = (node[2] or bytearray()) + q(len(keys))
    value_node[which] = node


def records_tree(records):
    """[32,2] for records [(option spec or None, [(key spec, keys32,
    keys20)])] in hand-over order."""
    node = [None, None, None]
    if records:
        node[0] = bytearray()
        option, inner = [None, None], [None, None, None]
        for spec, entries in records:
            if spec is None:
                option[1] = (option[1] or bytearray()) + q(1)
            else:
                option[0] = option[0] if option[0] is not None else [None] * CHILDREN
                put_p(option[0], spec)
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

def field_bytes(variant, index, kind, width, seed=0):
    """Fixture value of one field. An option field is None when
    variant + 3 * index + seed is odd, so seeds 0 and 1 flip every option."""
    if kind in MAP_KINDS:
        # 0 to 3 entries; key and value lengths vary, the empty string
        # included; option values alternate between None and Some.
        key_kind, value_kind = MAP_KINDS[kind]
        step = 3 if value_kind in OPTION_KINDS else 2
        count = (variant + index + seed) % 4
        return [(field_bytes(variant, index + step * e, key_kind, 0, seed + 3),
                 field_bytes(variant, index + step * e + 1, value_kind, 0, seed + 5)) for e in range(count)]
    if kind in OPTION_KINDS:
        if (variant + 3 * index + seed) % 2:
            return None
        inner = OPTION_KINDS[kind]
        if inner == "u8":
            return bytes([(variant + index + seed) // 2 & 1])   # 0 or 1, never the niche 2
        value = field_bytes(variant, index, inner, LEAF_KINDS.get(inner, 0), seed)
        assert inner != "raw8" or any(value), "qword 0 is None"
        return value
    if kind == "string":
        width = (variant * 3 + index * 5 + seed * 7) % 13
    return bytes((variant * 31 + index * 17 + seed * 101 + i * 13 + 5) & 0xFF for i in range(width))


def p_spec(variant, seed=0):
    """(variant, [field values]) of the fixture value."""
    return variant, [field_bytes(variant, i, kind, w, seed) for i, (_, _, kind, w) in enumerate(ARMS[variant])]


def none_slot(kind):
    """0x18-byte map slot of an opt_string None: the word 1 << 63 at +0 (the
    rule eq64:1 << 63), then bytes the visitor does not read."""
    rule, at, size = OPTION_LAYOUT[kind]
    assert OPTION_KINDS[kind] == "string" and (rule, at, size) == ("eq64:0x8000000000000000", 0, 0x18)
    return (1 << 63).to_bytes(8, "little") + bytes(range(0xA0, 0xB0))


def p_bytes(spec, filler=0, strings=None, rings=None):
    """P image of a spec, and the fill of its string bytes placed from the
    heap address `strings` on and of its map rings (0x400 bytes each) from
    `rings` on. The filler pattern is never read."""
    variant, fields = spec
    data = bytearray((filler * 41 + i * 7 + 3) & 0xFF for i in range(0xF0))
    data[0:8] = (TAG_BASE + variant).to_bytes(8, "little")
    fill = []

    def string(value):
        nonlocal strings
        assert strings is not None
        fill.append((strings, bytes(value)))
        words = (len(value) + 3, strings, len(value))
        strings += (len(value) + 16) & ~15
        return b"".join(w.to_bytes(8, "little") for w in words)

    for (_, offset, kind, width), value in zip(ARMS[variant], fields):
        if kind in MAP_KINDS:
            # Ring of capacity n + 1 with head n: entry i at slot (n + i) % (n + 1).
            n = len(value)
            if n:
                assert rings is not None and n * MAP_ENTRY < 0x400
                words = (n + 1, rings, n, n)
                value_kind = MAP_KINDS[kind][1]
                for i, (key, item) in enumerate(value):
                    slot = none_slot(value_kind) if item is None else string(item)
                    fill.append((rings + MAP_ENTRY * ((n + i) % (n + 1)), string(key) + slot))
                rings += 0x400
            else:
                words = (0, 8, 0, 0)
            data[offset:offset + MAP_SIZE] = b"".join(w.to_bytes(8, "little") for w in words)
            continue
        if kind in OPTION_KINDS:
            # The bytes a rule does not read keep the filler pattern.
            rule, at, size = OPTION_LAYOUT[kind]
            assert width == size
            op, bits, word = rule[:2], int(rule[2:].split(":")[0]), int(rule.split(":")[1], 16)
            n = bits // 8
            if value is None:
                data[offset:offset + n] = (word if op == "eq" else word ^ 1).to_bytes(n, "little")
            else:
                raw = string(value) if OPTION_KINDS[kind] == "string" else value
                if op == "ne":
                    data[offset:offset + n] = word.to_bytes(n, "little")
                data[offset + at:offset + at + len(raw)] = raw
                assert op == "ne" or int.from_bytes(data[offset:offset + n], "little") != word
            continue
        if kind == "string":
            value = string(value)
        data[offset:offset + width] = value
    return bytes(data), fill


def none_bytes(filler=0):
    data = bytearray((filler * 41 + i * 7 + 3) & 0xFF for i in range(0xF0))
    data[0:4] = NONE_TAG.to_bytes(4, "little")
    return bytes(data)


def entry_keys(record, entry, n32, n20):
    seed = 16 * record + 4 * entry
    return ([VTG.key(seed + i, 32) for i in range(n32)],
            [VTG.key(100 + seed + i, 20) for i in range(n20)])


def field_text(value, kind):
    if kind in MAP_KINDS:
        # `m` and the entries `key=value`, joined by `.`, each in its kind's text.
        key_kind, value_kind = MAP_KINDS[kind]
        return "m" + ".".join("%s=%s" % (field_text(k, key_kind), field_text(v, value_kind)) for k, v in value)
    if kind in OPTION_KINDS:
        return "-" if value is None else "+" + value.hex()
    return value.hex() or "_"


def spec_text(spec):
    """`vv:f,f` with each field in hex; an empty string field is `_`; an
    option field is `-` (None) or `+` and its payload in hex."""
    variant, fields = spec
    return "%02x:%s" % (variant, ",".join(field_text(f, k) for f, (_, _, k, _) in zip(fields, ARMS[variant])))


def mapped_variants():
    return [v for v in sorted(ARMS) if mapped(v)]


def option_variants():
    """Mapped variants with an option or map field: their oracle rows use
    seeds 0 and 1 (and 2 for a map, so 0 to 3 entries all occur)."""
    return [v for v in mapped_variants() if any(k in OPTION_KINDS or k in MAP_KINDS for _, _, k, _ in ARMS[v])]


def map_variants():
    return [v for v in mapped_variants() if any(k in MAP_KINDS for _, _, k, _ in ARMS[v])]


def extra_seeds():
    """(variant, seed) of the single-value rows after seed 0."""
    return [(v, 1) for v in option_variants()] + [(v, 2) for v in map_variants()]


# Accumulations: several values (variant, seed) into one P node, in visit order.
ACCUMULATIONS = (
    ((0x09, 0), (0x09, 1)),
    ((0x19, 0), (0x01, 0), (0x19, 2)),
    ((0x31, 0), (0x31, 1), (0x12, 0), (0x21, 0)),
    ((0x37, 0), (0x6C, 0), (0x0D, 0), (0x37, 3)),
    ((0x2A, 0), (0x03, 0), (0x2A, 1), (0x61, 2), (0x03, 3)),
    # Options: None only (child 0 stays absent), None then Some then None,
    # all eight options of 0x5a twice, string and fixed-width payloads.
    ((0x29, 0), (0x29, 2)),
    ((0x29, 0), (0x29, 1), (0x29, 2)),
    ((0x5A, 0), (0x5A, 1), (0x5A, 3)),
    ((0x40, 0), (0x40, 1), (0x36, 0), (0x60, 1), (0x36, 1)),
    ((0x26, 0), (0x1A, 1), (0x26, 1), (0x6B, 0), (0x1A, 0), (0x00, 0)),
    # Maps: entries of several values accumulate; an empty map adds only its count.
    ((0x13, 0), (0x14, 1), (0x13, 3), (0x15, 2), (0x13, 1)),
    # Maps of option values: None and Some values of several maps in one option branch.
    ((0x64, 1), (0x66, 0), (0x6D, 2), (0x64, 2), (0x66, 1), (0x13, 0)),
)
# Slot 32 cases: records as (option, [(key, n32, n20)]) where option is None
# or (variant, seed) and key is (variant, seed).
SLOT32_CASES = (
    ("vtg", [((0x09, 0), [])]),
    ("vtg", [((0x19, 0), []), (None, []), ((0x31, 1), [])]),
    ("", [(None, [((0x01, 0), 0, 0)])]),
    ("vtg", [((0x3D, 0), [((0x25, 0), 2, 1), ((0x12, 0), 0, 0)]), (None, [((0x25, 1), 1, 3)])]),
    ("验证", [((0x12, 0), []), ((0x28, 0), [((0x6C, 0), 0, 2)]), ((0x09, 2), []), (None, [])]),
    ("vtg", [((0x5F, 0), [((0x18, 1), 1, 0)]), ((0x2A, 2), [((0x51, 0), 0, 1), ((0x62, 1), 0, 0)])]),
    ("vtg", [((0x29, 1), [((0x40, 0), 1, 0)]), (None, [((0x26, 1), 0, 0)])]),
)


def slot32_records(case):
    """Records [(option spec or None, [(key spec, keys32, keys20)])]."""
    _, records = case
    out = []
    for r, (option, entries) in enumerate(records):
        rows = []
        for e, (key, n32, n20) in enumerate(entries):
            keys32, keys20 = entry_keys(r, e, n32, n20)
            rows.append((p_spec(*key), keys32, keys20))
        out.append((None if option is None else p_spec(*option), rows))
    return out


def case_text(case):
    name, records = case
    parts = []
    for option, entries in records:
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
        lines.append("\t".join(("p", spec_text(spec)) + digest_lines(p_tree([spec]))))
    for variant, seed in extra_seeds():
        spec = p_spec(variant, seed)
        lines.append("\t".join(("p", spec_text(spec)) + digest_lines(p_tree([spec]))))
    for case in ACCUMULATIONS:
        specs = [p_spec(v, s) for v, s in case]
        lines.append("\t".join(("p", ";".join(spec_text(s) for s in specs)) + digest_lines(p_tree(specs))))
    for case in SLOT32_CASES:
        tree = slot32_tree(case[0].encode(), slot32_records(case))
        lines.append("\t".join(("slot32",) + case_text(case) + digest_lines(tree)))
    return lines


if __name__ == "__main__":
    BASE.self_test()
    print("\n".join(oracle_lines()))
