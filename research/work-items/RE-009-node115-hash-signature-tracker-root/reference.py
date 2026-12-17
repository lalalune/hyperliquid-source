#!/usr/bin/env python3
"""Independent reference for the node #115 hash-signature tracker root subtree.

Pure Python (no third-party packages): a BLAKE3 implementation written from
the published specification, the reduction-tree MessagePack preimage, and a
model of the native collector tree the slot 56/57 visitors build. verify.py
imports this module; run alone it prints the oracle lines.
"""

import calendar
import struct

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
MASK = 0xFFFFFFFF


def _g(v, a, b, c, d, x, y):
    v[a] = (v[a] + v[b] + x) & MASK
    v[d] = ((v[d] ^ v[a]) >> 16 | (v[d] ^ v[a]) << 16) & MASK
    v[c] = (v[c] + v[d]) & MASK
    v[b] = ((v[b] ^ v[c]) >> 12 | (v[b] ^ v[c]) << 20) & MASK
    v[a] = (v[a] + v[b] + y) & MASK
    v[d] = ((v[d] ^ v[a]) >> 8 | (v[d] ^ v[a]) << 24) & MASK
    v[c] = (v[c] + v[d]) & MASK
    v[b] = ((v[b] ^ v[c]) >> 7 | (v[b] ^ v[c]) << 25) & MASK


def _compress(cv, block, counter, length, flags):
    m = list(struct.unpack("<16I", block.ljust(64, b"\0")))
    v = list(cv) + list(IV[:4]) + [counter & MASK, counter >> 32, length, flags]
    for _ in range(7):
        _g(v, 0, 4, 8, 12, m[0], m[1])
        _g(v, 1, 5, 9, 13, m[2], m[3])
        _g(v, 2, 6, 10, 14, m[4], m[5])
        _g(v, 3, 7, 11, 15, m[6], m[7])
        _g(v, 0, 5, 10, 15, m[8], m[9])
        _g(v, 1, 6, 11, 12, m[10], m[11])
        _g(v, 2, 7, 8, 13, m[12], m[13])
        _g(v, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in PERMUTATION]
    return [v[i] ^ v[i + 8] for i in range(8)]


def _chunk(data, counter, root):
    cv = list(IV)
    blocks = [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
    for index, block in enumerate(blocks):
        flags = (CHUNK_START if index == 0 else 0) | (CHUNK_END if index == len(blocks) - 1 else 0)
        if root and index == len(blocks) - 1:
            flags |= ROOT
        cv = _compress(cv, block, counter, len(block), flags)
    return cv


def _subtree(data, first_chunk, root):
    chunks = max(1, -(-len(data) // 1024))
    if chunks == 1:
        return _chunk(data, first_chunk, root)
    left = 1 << ((chunks - 1).bit_length() - 1)
    left_cv = _subtree(data[:left * 1024], first_chunk, False)
    right_cv = _subtree(data[left * 1024:], first_chunk + left, False)
    block = struct.pack("<8I", *left_cv) + struct.pack("<8I", *right_cv)
    return _compress(IV, block, 0, 64, PARENT | (ROOT if root else 0))


def blake3(data):
    return struct.pack("<8I", *_subtree(bytes(data), 0, True))


def self_test():
    """Published BLAKE3 test vectors (input byte i is i mod 251)."""
    vectors = {
        0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        65: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
        1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
    }
    for length, expected in vectors.items():
        assert blake3(bytes(i % 251 for i in range(length))).hex() == expected, length
    return len(vectors)


# Reduction-tree preimage: rows are [index, value]; a leaf value is the
# MessagePack str8 "0x" + 64 lowercase hex digits of the leaf digest.
def _uint(n):
    if n < 0x80:
        return bytes([n])
    for tag, width in ((0xCC, 1), (0xCD, 2), (0xCE, 4), (0xCF, 8)):
        if n < 1 << (8 * width):
            return bytes([tag]) + n.to_bytes(width, "big")
    raise ValueError(n)


def _array(n):
    if n < 16:
        return bytes([0x90 | n])
    if n < 1 << 16:
        return b"\xdc" + n.to_bytes(2, "big")
    return b"\xdd" + n.to_bytes(4, "big")


def encode(node):
    """node is ('leaf', digest) or ('nested', [(index, node), ...])."""
    if node[0] == "leaf":
        return b"\xd9\x42" + b"0x" + node[1].hex().encode()
    out = _array(len(node[1]))
    for index, child in node[1]:
        out += b"\x92" + _uint(index) + encode(child)
    return out


# Native collector model: None is the absent sentinel, bytearray a leaf
# buffer, list a branch with a fixed child count.
def _sub(node, index, children):
    if node[index] is None:
        node[index] = [None] * children
    assert isinstance(node[index], list) and len(node[index]) == children
    return node[index]


def _put(node, index, data):
    if node[index] is None:
        node[index] = bytearray()
    node[index] += data


def reduce(node):
    if isinstance(node, bytearray):
        return ("leaf", blake3(node))
    return ("nested", [(i, reduce(c)) for i, c in enumerate(node) if c is not None])


def q(n):
    return struct.pack("<Q", n)


def time_leaf(date, secs, frac):
    """12-byte leaf written by 0x141b1e0 from a packed date, second of day and fraction."""
    year = date >> 13
    ordinal = (date >> 4) & 0x1FF
    y = year - 1
    days = 0
    if year <= 0:
        cycles = (1 - year) // 400 + 1
        y += cycles * 400
        days -= cycles * 146097
    hundreds = y // 100
    days += ordinal + ((y * 1461) >> 2) - hundreds + (hundreds >> 2) - 719163
    return struct.pack("<qI", days * 86400 + secs, frac)


def _signature(node, sig):
    r, s, v = sig
    _put(node, 0, r)
    _put(node, 1, s)
    _put(node, 2, bytes([v]))


def _signature_map(node, entries):
    for key, _ in entries:
        _put(node, 0, key)
    for _, sig in entries:
        _signature(_sub(node, 1, 3), sig)
    _put(node, 2, q(len(entries)))


def tracker_tree(t):
    root = [None] * 6
    raw = _sub(root, 0, 3)
    _put(raw, 0, q(len(t["name"])) + t["name"])
    hsc = _sub(raw, 1, 3)
    _put(hsc, 0, q(t["hsc"][0]))
    _put(hsc, 1, q(t["hsc"][1]))
    _put(hsc, 2, b"")
    heights = _sub(raw, 2, 3)
    for height, _ in t["heights"]:
        _put(heights, 0, q(height))
    for _, (state, votes) in t["heights"]:
        record = _sub(heights, 1, 2)
        status = _sub(record, 0, 2)
        if state is None:
            _put(status, 1, q(1))
        else:
            _put(status, 0, state)
            _put(status, 1, q(0))
        vote_map = _sub(record, 1, 3)
        for digest, _ in votes:
            _put(vote_map, 0, digest)
        for _, (keyed, by_address) in votes:
            sets = _sub(vote_map, 1, 2)
            _signature_map(_sub(sets, 0, 3), keyed)
            _signature_map(_sub(sets, 1, 3), by_address)
        _put(vote_map, 2, q(len(votes)))
    _put(heights, 2, q(len(t["heights"])))
    qrs = _sub(root, 1, 2)
    for height, digest, first, second in t["qrs"]:
        record = _sub(qrs, 0, 2)
        _put(record, 0, q(height))
        quorum = _sub(record, 1, 3)
        _put(quorum, 0, digest)
        _signature_map(_sub(quorum, 1, 3), first)
        _signature_map(_sub(quorum, 2, 3), second)
    _put(qrs, 1, q(len(t["qrs"])))
    _put(root, 2, q(t["highest_quorum_height"]))
    htm = _sub(root, 3, 3)
    for height, _ in t["htm"]:
        _put(htm, 0, q(height))
    for _, value in t["htm"]:
        _put(_sub(htm, 1, 1), 0, time_leaf(*value))
    _put(htm, 2, q(len(t["htm"])))
    _put(root, 4, q(t["adu"]))
    h = _sub(root, 5, 2)
    _put(h, 0, bytes([t["h_flag"]]))
    option = _sub(h, 1, 2)
    if t["h_digest"] is None:
        _put(option, 1, q(0))
    else:
        _put(option, 0, t["h_digest"])
        _put(option, 1, q(1))
    return root


# Deterministic fixture values shared with tests/signature_tracker_root.rs.
def pattern(seed, length):
    return bytes((seed * 31 + i * 7) & 0xFF for i in range(length))


def signature(seed):
    return (pattern(seed, 32), pattern(seed + 1, 32), 27 + (seed & 1))


def packed_date(year, ordinal):
    return (year << 13) | (ordinal << 4)


def cases():
    empty = {
        "name": b"", "hsc": (0, 0), "heights": [], "qrs": [], "highest_quorum_height": 0,
        "htm": [], "adu": 0, "h_flag": 0, "h_digest": None,
    }
    populated = {
        "name": b"tracker-fixture",
        "hsc": (0x3FF8000000000000, 0xC002000000000000),
        "heights": [
            (100, (pattern(1, 32), [(pattern(2, 32), (
                [(pattern(3, 32), signature(4))],
                [(pattern(5, 20), signature(6)), (pattern(7, 20), signature(8))],
            ))])),
            (101, (None, [])),
        ],
        "qrs": [
            (90, pattern(9, 32), [(pattern(10, 20), signature(11))], []),
            (95, pattern(12, 32), [], [(pattern(13, 20), signature(14))]),
        ],
        "highest_quorum_height": 95,
        "htm": [(100, (packed_date(2024, 61), 43205, 250_000_000)), (101, (packed_date(1970, 1), 0, 0))],
        "adu": 0x3FE0000000000000,
        "h_flag": 1,
        "h_digest": pattern(15, 32),
    }
    absent = dict(populated, h_flag=0, h_digest=None)
    return [("empty", empty), ("populated", populated), ("populated_h_absent", absent)]


TIME_CASES = [(1970, 1, 0, 0), (2024, 61, 43205, 250_000_000), (1969, 365, 86399, 999_999_999),
              (1, 1, 0, 0), (9999, 365, 86399, 1_999_999_999), (0, 366, 3600, 7),
              (-1, 1, 0, 1), (-400, 60, 1, 2), (-401, 365, 86399, 3)]


def calendar_timestamp(year, ordinal, secs):
    """Proleptic Gregorian seconds since 1970 by a different route (calendar.timegm, 400-year shift)."""
    shift = 0
    while year + 400 * shift < 1:
        shift += 1
    base = calendar.timegm((year + 400 * shift, 1, 1, 0, 0, 0))
    return base + (ordinal - 1) * 86400 + secs - shift * 146097 * 86400


def oracle_lines():
    lines = []
    for name, case in cases():
        node = reduce(tracker_tree(case))
        preimage = encode(node)
        lines.append(f"tree\t{name}\t{preimage.hex()}\t{blake3(preimage).hex()}")
    for year, ordinal, secs, frac in TIME_CASES:
        leaf = time_leaf(packed_date(year, ordinal), secs, frac)
        assert struct.unpack("<q", leaf[:8])[0] == calendar_timestamp(year, ordinal, secs)
        lines.append(f"time\t{year}\t{ordinal}\t{secs}\t{frac}\t{leaf.hex()}")
    return lines


if __name__ == "__main__":
    self_test()
    print("\n".join(oracle_lines()))
