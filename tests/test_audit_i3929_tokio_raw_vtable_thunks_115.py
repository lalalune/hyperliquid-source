"""Verification and negative controls for RE-002-i3929-tokio-raw-vtable-thunks (node #115, Refs #3929)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-i3929-tokio-raw-vtable-thunks"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import verify_packets  # noqa: E402
from byte_progress import compare  # noqa: E402


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_trt_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TokioRawVtableThunks115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()

    def test_verify_and_manifest(self):
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        names = set(rel for _, rel in entries)
        for rel in ("README.md", "census.py", "census.json", "bodies.bin", "offline.log"):
            self.assertIn(rel, names)
        for digest, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), digest, rel)

    def test_counts_match_log(self):
        d = self.doc
        self.assertEqual((d["window_count"], d["total_bytes"], d["relocation_qualified_windows"]), (180, 900, 180))
        self.assertEqual(d["raw_equal_bytes"], 180)
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertIn("VERIFIED: 180 tokio raw vtable thunk windows, 900 B, 180 relocation-qualified, 180 raw-equal B", log)
        self.assertIn("registered 180 windows from " + REL, log)
        self.assertIn("overlaps_rc=0", log)
        s = d["stats"]
        accepted = sum(v for k, v in s.items() if k.startswith("accepted_"))
        self.assertEqual(accepted, 180)
        self.assertEqual(accepted + s["rejected_destination_unregistered"]
                         + s["rejected_no_unique_raw_thunk_for_destination"]
                         + s.get("rejected_vtable_slot", 0), s["lower_unregistered_5b_jmp"])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        rows = [w for w in reg["windows"] if w["id"].startswith(self.mod.WINDOW_PREFIX)]
        self.assertEqual(len(rows), 180)
        for w in rows:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
            self.assertTrue(w["label"].startswith("tokio relocation-qualified match: _ZN5tokio7runtime4task3raw"))
        self.assertEqual(reg["evidence_sha256"][REL + "/census.json"], _sha((PACKET / "census.json").read_bytes()))

    def test_flipped_opcode_is_not_qualified(self):
        body = (PACKET / "bodies.bin").read_bytes()[:5]
        r = self.doc["records"][0]
        tgt = bytearray(self.target[r["start"] - 0x1000:r["start"] - 0x1000 + 5])
        self.assertEqual(_sha(bytes(tgt)), r["target_body_sha256"])
        tgt[0] = 0xE8
        self.assertFalse(compare(body, bytes(tgt), r["relocations"])["relocation_qualified"])

    def test_wrong_slot_and_wrong_callee_are_rejected(self):
        rel = self.mod.relative_relocs(self.target)
        inv = self.mod.inverse(rel)
        r = next(x for x in self.doc["records"] if x["raw_name"] == "poll")
        self.assertEqual(self.mod.check_vtable(rel, inv, r["start"], "poll"), r["vtable"])
        self.assertIsNone(self.mod.check_vtable(rel, inv, r["start"], "shutdown"))
        other = next(x for x in self.doc["records"] if x["raw_name"] == "shutdown")
        self.assertNotEqual(self.mod.strip(other["source_callee_symbol"]), r["destination_symbol"])

    def test_raw_name_parser(self):
        self.assertEqual(self.mod.raw_name("_ZN5tokio7runtime4task3raw4poll17h0123456789abcdefE"), "poll")
        self.assertIsNone(self.mod.raw_name("_ZN5tokio7runtime4task3raw8schedule17h0123456789abcdefE"))
        self.assertIsNone(self.mod.raw_name("_ZN5tokio7runtime4task3raw5poll17h0123456789abcdefE"))


if __name__ == "__main__":
    unittest.main()
