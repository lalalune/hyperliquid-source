"""Check the writer iterator cleanup and its release edges against node 115."""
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
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-012-i3911-writer-iterator-cleanup'


class WriterIteratorCleanup(unittest.TestCase):
    def test_complete_windows(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        text = next(s for s in sections(node) if s["name"] == ".text")
        shift = text["offset"] - text["address"]
        # The rust-core relocation wave later filled these rows from node #115; check them as registered before it.
        rows = {w["start"]: unfilled(w, DEPENDENCY_WAVES) for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-writer-iterator-cleanup-")}
        self.assertEqual(sorted(rows), sorted(r["start"] for r in report["records"]))
        self.assertEqual((len(rows), len(archive)), (3, 390))
        total = raw = nonfield = slots = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            row = rows[s]
            self.assertEqual(row["end"], end)
            off = r["source_offset"]
            src = archive[off:off+end-s]
            dst = node[s+shift:end+shift]
            self.assertEqual(hashlib.sha256(src).hexdigest(), r["source_body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), row["target_body_sha256"])
            if s == 0x4c2b990:
                # The registry holds the complete match of RE-002-node115-i11390-a for this one.
                other = "research/work-items/RE-002-node115-i11390-a/"
                self.assertEqual((row["evidence"], row["source"]["path"]), (other + "records.json", other + "body.bin"))
                self.assertEqual(row["relocations"], {"path": other + "records.json", "pointer": ["relocations"]})
                fields = json.loads((ROOT / row["evidence"]).read_bytes())["relocations"]
                full = compare((ROOT / row["source"]["path"]).read_bytes(), dst, fields)
                self.assertTrue(full["relocation_qualified"])
                self.assertEqual((full["raw_equal_bytes"], full["equal_non_relocation_bytes"]), (51, 49))
                self.assertEqual([f["offset"] for f in fields], [f["offset"] for f in r["relocations"]])
            else:
                self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
                self.assertEqual((row["source"]["offset"], row["source"]["body_sha256"]), (off, r["source_body_sha256"]))
            result = compare(src, dst, r["relocations"])
            self.assertEqual(result, r["comparison"])
            self.assertEqual(result["relocation_qualified"], s != 0x4c2b990)
            self.assertFalse(result["raw_equal"])
            total += len(dst)
            raw += result["raw_equal_bytes"]
            nonfield += result["equal_non_relocation_bytes"]
            for field, expected in zip(r["relocations"], r["edges"], strict=True):
                pos = field["offset"]
                self.assertEqual(src[pos:pos+4], bytes(4))
                self.assertEqual(s+pos+4+struct.unpack_from("<i", dst, pos)[0], expected)
                slots += 1
            if s == 0x4c2b990:
                self.assertEqual(result["non_relocation_difference_offsets"], [6, 17])
                a, b = (struct.unpack_from("<q", code, 6)[0] for code in (src, dst))
                self.assertEqual((src[17], dst[17]), (0x7d, 0x7f))
                self.assertEqual((a, b), (2-2**63, 1-2**63))
                for word in [-2**63, b, a, a+1, -1, 0, 1, 2**63-1]:
                    self.assertEqual(word >= a, word > b)
            elif s == 0x59d1b60:
                self.assertEqual(dst.count(bytes.fromhex("f8000000")), 4)
        self.assertEqual((total, raw, nonfield, slots), (390, 338, 328, 15))
