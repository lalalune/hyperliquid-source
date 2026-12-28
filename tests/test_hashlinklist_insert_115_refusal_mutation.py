import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import hashlinklist_insert_115 as mod

class Run682(unittest.TestCase):
    def test_refused_insert_leaves_count(self):
        rep = mod.HashLinkListRep(bucket_count=1, terminal=mod.identity_transform)
        head = mod.IndexNode(7)
        bad = mod.Record(b"a")
        bad.key = 123
        head.index = [bad]
        rep.buckets[0] = head
        with self.assertRaises(ValueError):
            rep.insert(mod.Record(b"x"))
        self.assertEqual(head.count, 7)
        self.assertEqual(head.index, [bad])
    def test_malformed_record_and_encoded_refuse(self):
        head = mod.IndexNode(0)
        bad = mod.Record(b"a")
        bad.key = "notbytes"
        with self.assertRaises(ValueError):
            head.insert(bad)
        self.assertEqual(head.index, [])
        with self.assertRaises(ValueError):
            bad.encoded
        good = mod.Record(b"b")
        head.insert(good)
        head.insert(mod.Record(b"a"))
        self.assertEqual([r.key for r in head.index], [b"a", b"b"])
if __name__ == "__main__":
    unittest.main()
