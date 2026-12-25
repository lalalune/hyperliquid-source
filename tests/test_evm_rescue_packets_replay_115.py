"""Offline replay of the 15 evm packets landed by the sector 4 rescue (e0453c92b9) (#3918).

Their verify.py scripts need cargo (--rebuild). This test needs only the committed bodies and node #115: each
compiled body differs from the node bytes only inside its recorded relocation fields, and each record is a
registered window that cites the packet.
"""

import glob
import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ITEMS = ROOT / "research/work-items"
PACKETS = (
    "RE-011-i3918-evm-authorization-2337060", "RE-011-i3918-evm-envelope-2336a80",
    "RE-011-i3918-evm-header-fields-233a5b0", "RE-011-i3918-evm-reth-block-2333f10",
    "RE-011-i3918-evm-tx-fields-2339dc0", "RE-011-i3918-evm-tx-write-2331bf0",
    "RE-011-i3918-evm-vec-dynamic-23326f0", "RE-011-i3918-evm-vec-envelope-2336410",
    "RE-011-i3918-evm-vec-fields-233a4f0", "RE-011-i3918-evm-vec-price-2331e60",
    "RE-011-node115-evm-signed-cleanup-176ba60", "RE-011-node115-evm-signed-list-1768fe0",
    "RE-011-node115-evm-signed-prefix-1768f50", "RE-011-node115-evm-signed-wire-176a1f0",
    "RE-011-node115-evm-tx-wire-176b400",
)


CONTROLS = (0x1768680,)  # a control in its packet; registered as an exact copy


def segments(data):
    phoff = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    out = []
    for i in range(count):
        kind, _, off, va, _, filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * size)
        if kind == 1:
            out.append((va, off, filesz))
    return out


def node_bytes(data, segs, start, end):
    for va, off, size in segs:
        if va <= start and end <= va + size:
            return data[off + start - va:off + end - va]
    raise KeyError(hex(start))


def records(packet):
    doc = json.loads((ITEMS / packet / "records.json").read_text())
    if "records" in doc:
        return doc["records"]
    if "windows" in doc:
        return list(doc["windows"].values())
    return [doc]


def bodies(packet, recs):
    """The committed compiled body of each record, found by its digest."""
    files = dict()
    for path in sorted((ITEMS / packet).glob("*.bin")):
        files[hashlib.sha256(path.read_bytes()).hexdigest()] = path.read_bytes()
    blob = (ITEMS / packet / "bodies.bin").read_bytes() if (ITEMS / packet / "bodies.bin").exists() else b""
    out, at = [], 0
    for r in recs:
        n = r["end"] - r["start"]
        want = r.get("source_body_sha256") or r["source_sha256"]
        body = files.get(want)
        if body is None and hashlib.sha256(blob[at:at + n]).hexdigest() == want:
            body = blob[at:at + n]
        out.append(body)
        at += n
    return out


def fields(r):
    covered = set()
    for rel in r["relocations"]:
        covered.update(range(rel["offset"], rel["offset"] + rel["width"]))
    return covered


def outside(body, node, covered):
    return [i for i in range(len(body)) if body[i] != node[i] and i not in covered]


def registry():
    out = dict()
    paths = [str(ROOT / "research/byte-windows.json")] + sorted(glob.glob(str(ROOT / "research/byte-windows/*.json")))
    for path in paths:
        doc = json.loads(Path(path).read_text())
        for w in doc["windows"] if isinstance(doc, dict) else doc:
            if w.get("target", "node115") == "node115":
                out.setdefault((int(w["start"]), int(w["end"])), []).append(w)
    return out


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class EvmRescuePacketsReplay115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = NODE.read_bytes()
        cls.segs = segments(cls.data)
        cls.windows = registry()

    def test_node_digest(self):
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), SHA)

    def test_bodies_differ_only_in_relocation_fields(self):
        total = 0
        for packet in PACKETS:
            recs = records(packet)
            self.assertTrue(recs, packet)
            for r, body in zip(recs, bodies(packet, recs), strict=True):
                with self.subTest(packet=packet, start=hex(r["start"])):
                    self.assertIsNotNone(body, "compiled body not committed")
                    node = node_bytes(self.data, self.segs, r["start"], r["end"])
                    self.assertEqual(hashlib.sha256(node).hexdigest(), r["target_sha256"])
                    self.assertEqual(len(body), len(node))
                    diffs = [i for i in range(len(body)) if body[i] != node[i]]
                    self.assertEqual(diffs, sorted(r["raw_diff_offsets"]))
                    self.assertEqual(outside(body, node, fields(r)), [])
                    total += 1
        self.assertEqual(total, 34)

    def test_records_are_registered_with_this_evidence(self):
        for packet in PACKETS:
            for r in records(packet):
                with self.subTest(packet=packet, start=hex(r["start"])):
                    found = self.windows.get((r["start"], r["end"]), [])
                    self.assertEqual(len(found), 1, "extent registered once")
                    if r["start"] in CONTROLS:
                        continue
                    ev_chain = []
                    cur = found[0]
                    while cur is not None:
                        ev_chain.append(str(cur.get("evidence", "")))
                        cur = cur.get("prior_candidate")
                    self.assertTrue(any(packet in e for e in ev_chain), f"{packet} not in {ev_chain}")

    def test_control_flipped_byte_outside_fields(self):
        packet = "RE-011-i3918-evm-tx-write-2331bf0"
        r = records(packet)[0]
        body = bytearray(bodies(packet, [r])[0])
        covered = fields(r)
        i = next(i for i in range(len(body)) if i not in covered)
        body[i] ^= 1
        node = node_bytes(self.data, self.segs, r["start"], r["end"])
        self.assertEqual(outside(bytes(body), node, covered), [i])

    def test_control_dropped_relocation(self):
        packet = "RE-011-node115-evm-signed-wire-176a1f0"
        r = records(packet)[0]
        body = bodies(packet, [r])[0]
        node = node_bytes(self.data, self.segs, r["start"], r["end"])
        rel = next(x for x in r["relocations"] if any(body[i] != node[i] for i in range(x["offset"], x["offset"] + x["width"])))
        short = dict(r, relocations=[x for x in r["relocations"] if x is not rel])
        self.assertNotEqual(outside(body, node, fields(short)), [])


if __name__ == "__main__":
    unittest.main()
