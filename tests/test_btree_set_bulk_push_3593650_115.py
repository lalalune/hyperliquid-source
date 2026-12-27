"""RE-002 #11390: the committed alloc bulk_push body against node #115 0x3593650."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import unfilled  # noqa: E402  (default pattern: relocation-fill packets only, which include the RE-002 i11390 waves)

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11390-btree-set-bulk-push-3593650-115"
SHARD = ROOT / "research/byte-windows/re-002-i11390-btree-set-bulk-push-3593650.json"

spec = importlib.util.spec_from_file_location("btree_set_bulk_push_3593650", PKT / "verify.py")
verify = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = verify
spec.loader.exec_module(verify)


class BTreeSetBulkPush(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Image()
        cls.meta, cls.bodies, cls.facts = verify.check(cls.target)

    def test_manifest_and_lock(self):
        lines = (PKT / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 10)  # every file but this one and offline.log
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text())

    def test_three_bodies_equal_outside_relocations(self):
        self.assertEqual([(f["role"], f["start"], f["end"], f["relocations"]) for f in self.facts],
                         [("bulk_push", 0x3593650, 0x3593FAC, 25), ("bulk_build", 0x38FFFF0, 0x3900105, 5),
                          ("insert_tail", 0x4363500, 0x4363679, 2)])
        for f in self.facts:
            self.assertEqual(f["bytes_outside_relocations"] + 4 * f["relocations"], f["length"])
        push = self.facts[0]
        self.assertEqual((push["constants"], push["imports"]), (7, ["_Unwind_Resume", "memcpy", "memmove"]))
        self.assertEqual(len(push["named"]), 5)

    def test_the_matched_caller_calls_the_registered_body(self):
        push, caller = self.meta["records"][0], self.meta["support"][0]
        calls = [r for r in caller["relocations"] if r["symbol"] == push["symbol"]]
        self.assertEqual(len(calls), 1)
        at = caller["start"] + calls[0]["offset"]
        rel = int.from_bytes(self.target.read(at, 4), "little", signed=True)
        self.assertEqual(at + 4 + rel, push["start"])
        self.assertEqual(self.facts[1]["named"]["9bulk_push"], hex(push["start"]))

    def test_key_layout_is_read_from_the_registered_body(self):
        at = lambda va, text: self.assertEqual(self.target.read(va, len(text) // 2).hex(), text, hex(va))
        at(0x3593A3A, "bf20020000")    # mov edi,0x220: a leaf of eleven 48-byte keys
        at(0x35939E5, "bf80020000")    # mov edi,0x280: the same with twelve edges
        at(0x35937E2, "4883fb03")      # cmp rbx,3: nothing kept back
        at(0x359381A, "4883fb02")      # cmp rbx,2: kept back, no key
        at(0x359391F, "4839f3")        # cmp rbx,rsi: the two first words
        at(0x359392E, "4885db")        # test rbx,rbx: the word at +0x08 only when the first word is not 0
        at(0x359393B, "483b4c2418")    # cmp rcx,[rsp+0x18]: the word at +0x08
        at(0x359394A, "483b4c2420")    # cmp rcx,[rsp+0x20]: the word at +0x10, last

    def test_controls_are_refused(self):
        self.assertEqual(len(verify.controls(self.target, self.meta, self.bodies)), 8)

    def test_registered_window_names_this_record(self):
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(windows), 1)
        # The row as this packet registered it, before the RE-002 rust-alloc relocation wave filled its fields from #115.
        window, record = unfilled(windows[0]), self.meta["records"][0]
        self.assertEqual((window["id"], window["start"], window["end"]), (record["id"], record["start"], record["end"]))
        self.assertEqual(window["source"]["body_sha256"], record["source_body_sha256"])
        self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])
        self.assertEqual(window["relocations"]["pointer"], ["records", 0, "relocations"])
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), index["shards"])
        for name in ("records.json", "bodies.bin"):
            path = PKT / name
            self.assertEqual(index["evidence_sha256"][str(path.relative_to(ROOT))], hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
