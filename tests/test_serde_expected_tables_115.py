"""Independent whole-body checks for the remaining Serde Expected references."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

PACKET = Path("research/work-items/RE-002-node115-serde-expected-tables-link")
SEGMENTS = PACKET.parent / "RE-002-node115-serde-visitor-segments"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class SerdeExpectedTables(unittest.TestCase):
    def test_archive_links_and_controls(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(digest(node), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        sections_by_name = {s['name']: s for s in sections(node)}
        text = sections_by_name[".text"]
        delta = text["offset"] - text["address"]
        relro = sections_by_name[".data.rel.ro"]
        bias = relro["offset"] - relro["address"]
        rela = sections_by_name[".rela.dyn"]
        raw = node[rela["offset"]:rela["offset"] + rela["size"]]
        relative = {a: v for a, kind, v in struct.iter_unpack("<QQq", raw) if kind == 8}
        tables = json.loads((ROOT / PACKET / "candidate-tables.json").read_bytes())
        addresses = [t["vtable_va"] for t in tables]
        self.assertEqual(len(addresses), 8259)
        self.assertEqual(sorted(set(addresses)), addresses)
        for t in tables:
            a = t["vtable_va"]
            self.assertEqual(struct.unpack_from("<QQQ", node, a + bias), (0, 0, 1))
            self.assertTrue(all(a + i not in relative for i in (0, 8, 16)))
            self.assertEqual(relative[a + 24], t["fmt_va"])
        earlier = json.loads((ROOT / SEGMENTS / "comparison.json").read_bytes())["records"]
        partial = (ROOT / SEGMENTS / "placed.bin").read_bytes()
        previous = json.loads((ROOT / PACKET / "previous.json").read_bytes())
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        group = [w for w in registry["windows"] if w["id"].startswith("node115-serde-core-vis")]
        self.assertEqual((len(group), sum(w["end"] - w["start"] for w in group)), (28184, 3333920))
        self.assertTrue(all(w["source"]["body_sha256"] == w["target_body_sha256"] for w in group))
        path = PACKET / "linked-comparison.json"
        selected = {w["id"]: w for w in group if w["evidence"] == str(path)}
        records = json.loads((ROOT / path).read_bytes())["records"]
        rebuilt = (ROOT / PACKET / "linked-code.bin").read_bytes()
        self.assertEqual((len(records), len(rebuilt)), (2776, 322823))
        methods = runpy.run_path(str(ROOT / PACKET / "rebuild.py"))
        candidates = set(addresses)
        for i, (row, old) in enumerate(zip(records, previous, strict=True)):
            w = selected.pop(row["id"])
            self.assertEqual(w["prior_candidate"], dict(path=str(PACKET / "previous.json"), pointer=[i]))
            for key in ("id", "start", "end", "target_body_sha256", "label", "dependency"):
                self.assertEqual(w[key], old[key])
            prior = earlier[row["index"]]
            self.assertEqual(prior["id"], row["id"])
            pos, n = prior["source_offset"], row["length"]
            src = partial[pos:pos+n]
            self.assertEqual(digest(src), old["source"]["body_sha256"])
            field, = prior["relocations"]
            off = field["offset"]
            address = row["table"]
            self.assertIn(address, candidates)
            a = w["start"]
            expected = src[:off] + (address - a - off - 4).to_bytes(4, "little", signed=True) + src[off+4:]
            self.assertEqual(expected, node[a+delta:w["end"]+delta])
            self.assertEqual(expected, rebuilt[row["offset"]:row["offset"]+n])
            self.assertEqual(digest(expected), w["target_body_sha256"])
            if i in (0, len(records)//2, len(records)-1):
                target = bytes.fromhex(w["target_body_sha256"])
                self.assertEqual(methods["choose"](src, off, a, addresses, target),
                                 (address, expected, row["trial_digest"]))
                with self.assertRaises(ValueError):
                    methods["choose"](src, off, a, addresses + [address], target)
                with self.assertRaises(ValueError):
                    methods["choose"](src, off, a, candidates - {address}, target)
        self.assertFalse(selected)
