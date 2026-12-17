"""Issue #3909. Replay the three AwsName visitor links and corrupt each input."""
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-015-node115-constants-lazy-selectors/visitors"
V = runpy.run_path(str(HERE / "verify.py"))


class NameVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "records.json").read_bytes())
        cls.image = V["PARENT"]["ELF"].read_bytes()
        cls.frames, cls.sec, cls.links = V["PARENT"]["index"](cls.image)

    def read(self, section, va, length):
        area = self.sec[section]
        pos = va-area["address"]
        self.assertTrue(0 <= pos <= area["size"]-length)
        start = pos+area["offset"]
        return self.image[start:start+length]

    def test_exact_code_and_controls(self):
        self.assertEqual(self.report["sha256"], V["PARENT"]["SHA"])
        raw = (HERE / "source.bin").read_bytes()
        linked = (HERE / "linked.bin").read_bytes()
        self.assertEqual((len(raw), len(linked)), (11129, 11129))
        self.assertEqual([r["start"] for r in self.report["records"]], list(V["CASES"]))
        total = 0
        for row in self.report["records"]:
            va, fields = row["start"], row["fields"]
            extent = self.frames[va]["end"]-va
            self.assertEqual(row["offset"], total)
            source = raw[total:total+extent]
            expected = self.read(".text", va, extent)
            self.assertEqual(V["digest"](source), row["source_sha256"])
            self.assertEqual(V["digest"](expected), row["linked_sha256"])
            self.assertEqual(linked[total:total+extent], expected)
            self.assertEqual(V["place"](va, source, fields), expected)
            self.assertEqual(row["unwind"]["extra_target_nops"], 0)
            total += extent
            for i, (off, k, add, dest) in enumerate(fields):
                bad = fields.copy()
                bad[i] = [off, k, add, dest+8]
                self.assertNotEqual(V["place"](va, source, bad), expected)
                damaged = bytearray(source)
                damaged[off] ^= 1
                with self.assertRaises(ValueError):
                    V["place"](va, damaged, fields)
            wrong = {0x63F8788: 0x6410CE8, 0x14A1970: 0x159ABC0, 0x159ABC0: 0x14A1970}
            for role in (0x63F8788, 0x159ABC0 if va == 0x14C07C0 else 0x14A1970):
                changed = [[o, k, a, wrong[d] if d == role else d] for o, k, a, d in fields]
                self.assertNotEqual(V["place"](va, source, changed), expected)
        self.assertEqual(total, len(raw))

    def test_tables_and_peers(self):
        for row, count in zip(self.report["records"], [108, 12, 12], strict=True):
            table, va = row["table"], row["start"]
            actual = self.read(".rodata", table, 4*count)
            self.assertEqual(len(row["addends"]), count)
            for i, add in enumerate(row["addends"]):
                self.assertEqual(struct.unpack_from("<i", actual, i*4)[0], va+add-table-4*i)
            peer = row["peer"]
            self.assertNotIn(peer, V["CASES"])
            self.assertEqual(peer, V["PEERS"][V["CASES"][va][1]])
            site = peer + {0x14BE010: 123, 0x14BE0B0: 134}[peer]
            call = self.read(".text", site-1, 5)
            self.assertEqual(call[0], 0xe8)
            dest = site+4+struct.unpack_from("<i", call, 1)[0]
            self.assertIn(dest, [d for _, k, _, d in row["fields"] if k == 4])
            self.assertEqual(self.frames[dest]["end"]-dest, V["CASES"][va][1])
