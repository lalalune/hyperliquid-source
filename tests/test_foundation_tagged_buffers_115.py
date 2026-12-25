"""Keep type-layout corroboration separate from unlinked code coverage."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/tagged-buffers"


class TaggedBuffers(unittest.TestCase):
    def test_compiler_bytes_and_layouts(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        sec = {s["name"]: s for s in sections(node)}
        ro, rela = sec[".data.rel.ro"], sec[".rela.dyn"]
        rel = {k: v for k, kind, v in struct.iter_unpack(
            "<QQq", node[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-tagged-buffer-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (15, 84))
        counts = Counter()
        raw = total = references = 0
        for i, r in enumerate(report["records"]):
            s, end, key = r["start"], r["end"], r["layout"]
            counts[key] += 1
            w = rows[s]
            orig = w
            while isinstance(orig.get("prior_candidate"), dict) and "tagged-buffers" not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual(w["end"], end)
            self.assertEqual(ROOT / orig["source"]["path"], PACKET / "bodies.bin")
            self.assertEqual(ROOT / orig["evidence"], PACKET / "records.json")
            self.assertEqual(orig["relocations"], {"path": orig["evidence"], "pointer": ["records", i, "relocations"]})
            off = orig["source"]["offset"]
            src = archive[off:off+end-s]
            dst = node[s-4096:end-4096]
            self.assertEqual(hashlib.sha256(src).hexdigest(), orig["source"]["body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), w["target_body_sha256"])
            self.assertEqual(src[-7:], bytes.fromhex("ff2500000000c3"))
            field, = r["relocations"]
            self.assertEqual((field["symbol"], field["offset"], field["width"], field["kind"], field["addend"]),
                             ("_rjem_sdallocx", len(src)-5, 4, 9, -4))
            slot = end-1+struct.unpack_from("<i", dst, len(dst)-5)[0]
            self.assertEqual((slot, rel[slot]), (0x64df4a0, 0x635de30))
            result = compare(src, dst, r["relocations"])
            self.assertTrue(result["relocation_qualified"])
            self.assertFalse(result["raw_equal"])
            self.assertEqual(result, r["comparison"])
            raw += result["raw_equal_bytes"]
            total += len(src)
            if key != "Offset":
                self.assertEqual(src[:3], bytes.fromhex("803f0a" if key == "Bytes" else "833f02"))
                self.assertEqual(src[3], 0x72)
                self.assertEqual(5+src[4], len(src)-1)
                bad = bytearray(dst)
                bad[2] ^= 1
                self.assertFalse(compare(src, bad, r["relocations"])["relocation_qualified"])
            self.assertEqual(bool(r["vtable_candidates"]), key == "Offset")
            for item in r["vtable_candidates"]:
                ptr = item["slot"]
                self.assertEqual((rel[ptr], rel[ptr+24]), (s, item["method"]))
                self.assertEqual(struct.unpack_from("<QQ", node, ptr-ro["address"]+ro["offset"]+8), (56, 8))
                references += 1
        self.assertEqual(counts, {"Offset": 8, "Bytes": 5, "Data": 2})
        self.assertEqual((total, raw, references), (405, 346, 10))
