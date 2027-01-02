"""RE-002-i3929-p01-hyper-fork-near (node 115, issue 11389): verification and corruption controls."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-p01-hyper-fork-near"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402


def load():
    spec = importlib.util.spec_from_file_location("p01_hyper_fork_near", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HyperForkNear(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.data = (ROOT / cls.m.TARGET).read_bytes()
        text = cls.m.load_node115_elf(cls.data)[0]
        cls.t_va, cls.t_off = text["address"], text["offset"]

    def target(self, s, n):
        return self.data[self.t_off + s - self.t_va:self.t_off + s - self.t_va + n]

    def test_verify(self):
        self.m.verify()
        self.assertEqual(self.doc["window_count"], 13)
        self.assertEqual(self.doc["relocation_qualified_windows"], 9)
        self.assertTrue(all(r["start"] in self.m.ONLY for r in self.doc["records"]))

    def test_registered(self):
        registry = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
        windows = {w["id"]: w for p in registry for w in json.loads(p.read_text()).get("windows", [])}
        for r in self.doc["records"]:
            w = windows[r["id"]]
            if r["start"] == 0x14DC5D0:
                w, = as_registered([w], "RE-002-h1-reader-import")
                self.assertEqual(w["evidence"], "research/work-items/RE-002-h1-reader-import/records.json")
                self.assertIn("relocation-qualified match", w["label"])
                self.assertEqual(w["source"]["body_sha256"],
                                 "d5de05d61ef368f4cec17a545219a3f4a98513e4551ae22552b8ed9a4f63e28b")
                self.assertEqual((w["start"], w["end"], w["dependency"]), (r["start"], r["end"], r["dependency"]))
                w = w["prior_candidate"]
                self.assertEqual(w["id"], r["id"])
            if r["start"] == 0x14DD2D0:
                w, = as_registered([w], "RE-002-h1-poll-catch")
                self.assertEqual(w["evidence"], "research/work-items/RE-002-h1-poll-catch/records.json")
                self.assertIn("relocation-qualified match", w["label"])
                self.assertEqual(w["source"]["body_sha256"],
                                 "3271bf21c54cfb18386d981a7c9aa81a49fe3bd42742b95affd205e0f6e61370")
                self.assertEqual((w["start"], w["end"], w["dependency"]), (r["start"], r["end"], r["dependency"]))
                w = w["prior_candidate"]
                self.assertEqual(w["id"], r["id"])
            if r["start"] == 0x16CAE70:
                w, = as_registered([w], "RE-002-h1-recv-msg")
                self.assertEqual(w["evidence"], "research/work-items/RE-002-h1-recv-msg/records.json")
                self.assertIn("relocation-qualified match", w["label"])
                self.assertEqual(w["source"]["body_sha256"],
                                 "a98ae5a6bacc9b8eb22312e48bbb5273049a77b1f90ae45f87190bd83e151cea")
                self.assertEqual((w["start"], w["end"], w["dependency"]), (r["start"], r["end"], r["dependency"]))
                w = w["prior_candidate"]
                self.assertEqual(w["id"], r["id"])
            if r["start"] == 0x15CD520:
                w, = as_registered([w], "RE-002-h2-client-eos")
                # Check the replacement, then replay the original census assertions below.
                self.assertEqual(w["evidence"], "research/work-items/RE-002-h2-client-eos/records.json")
                self.assertIn("relocation-qualified match", w["label"])
                self.assertEqual(w["source"]["body_sha256"],
                                 "892352833edb0966e9502df3b31311d3ad01459c36656001b5773f9834ca827c")
                self.assertEqual((w["start"], w["end"], w["dependency"]), (r["start"], r["end"], r["dependency"]))
                w = w["prior_candidate"]
                self.assertEqual(w["id"], r["id"])
            w, = as_registered([w], "RE-002-i3929-p01-hyper-fork-near")
            self.assertEqual((w["start"], w["end"], w["dependency"]), (r["start"], r["end"], r["dependency"]))
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual("relocation-qualified match" in w["label"], r["relocation_qualified"])

    def test_changed_byte_lowers_equality(self):
        for r in self.doc["records"]:
            body = bytearray(self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
            tgt = self.target(r["start"], r["bytes"])
            masked = {x["offset"] + i for x in r["relocations"] for i in range(-4, 12)}
            at = next(i for i in range(len(body)) if i not in masked and body[i] == tgt[i])
            body[at] ^= 1
            got = self.m.compare(bytes(body), tgt, r["relocations"])
            self.assertFalse(got["relocation_qualified"], r["id"])
            self.assertLess(got["equal_non_relocation_bytes"], r["equal_non_relocation_bytes"], r["id"])


if __name__ == "__main__":
    unittest.main()
