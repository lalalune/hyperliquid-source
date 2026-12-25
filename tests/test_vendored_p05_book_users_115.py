import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p05-book-users"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


replay = load("p05_book_users", PACKET / "replay.py")


class BookUserRowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())

    def test_replay(self):
        self.assertEqual(replay.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), replay.image_of(self.proof["models"]))
        self.assertEqual([(r["start"], r["end"]) for r in self.proof["records"]],
                         [(0x1dc08c0, 0x1dc0dc5), (0x1dd3330, 0x1dd3835)])

    def test_mismatch_is_recorded(self):
        for r in self.proof["records"]:
            self.assertEqual(r["mismatch_outside"], [dict(offset=0x423, ours=0x48, node115=0x30)])
            self.assertEqual(r["raw_equal"], r["end"] - r["start"] - 112)

    def test_reject_other_byte(self):
        wrong = json.loads(json.dumps(self.proof["models"]))
        body = bytearray.fromhex(wrong[0]["body"])
        body[0x10] ^= 1
        wrong[0]["body"] = body.hex()
        with self.assertRaisesRegex(ValueError, "mismatch outside relocations"):
            replay.replay(wrong)

    def test_reject_other_callee(self):
        role = next(iter(replay.CALLS[0x1dc08c0]))
        replay.CALLS[0x1dc08c0][role] += 16
        try:
            with self.assertRaisesRegex(ValueError, "call of"):
                replay.replay(self.proof["models"])
        finally:
            replay.CALLS[0x1dc08c0][role] -= 16

    def test_shard_label(self):
        reg = load("p05_book_users_register", PACKET / "register.py")
        saved = reg.registered()
        live = json.loads(reg.SHARD.read_text())
        live["windows"] = [unfilled(w) for w in live["windows"]]
        self.assertEqual(live, saved)
        self.assertEqual([w["prior_candidate"] for w in saved["windows"]], reg.windows()["windows"])
        for w in saved["windows"]:
            self.assertEqual(w["component"], "orderbook")
            self.assertEqual(w["source"]["length"], 1285)
            start = w["source"]["offset"]
            body = (reg.ROOT / w["source"]["path"]).read_bytes()[start:start + 1285]
            self.assertEqual(body[0x423], 0x30)
            self.assertNotEqual(w["source"]["body_sha256"], w["prior_candidate"]["source"]["body_sha256"])
        for w in reg.windows()["windows"]:
            self.assertIn("unmatched same-extent candidate", w["label"])


if __name__ == "__main__":
    unittest.main()
