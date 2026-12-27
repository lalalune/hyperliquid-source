"""Offline checks of the JSON map readers with a second copy of the visitor result."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-small-map-json-wave4"
spec = importlib.util.spec_from_file_location("small_map_json_wave4", PACKET / "replay.py")
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)
base = replay.base


class SmallMapJsonWave4(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads((PACKET / "records.json").read_bytes())
        cls.image = base.Image()

    def code(self, r):
        return self.image.read(r["start"], r["end"] - r["start"], ".text")

    def test_replay(self):
        proof = replay.prove(self.saved["models"], [r["start"] for r in self.saved["records"]])
        self.assertEqual(json.loads(json.dumps(proof)), self.saved)
        live_doc = json.loads(replay.SHARD.read_bytes())
        exp_doc = replay.windows(proof)
        self.assertEqual(live_doc.get("schema_version"), exp_doc.get("schema_version"))
        self.assertEqual(len(live_doc["windows"]), len(exp_doc["windows"]))
        for live, exp in zip(live_doc["windows"], exp_doc["windows"]):
            orig = live
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual((live["id"], live["start"], live["end"], live["target_body_sha256"]),
                             (exp["id"], exp["start"], exp["end"], exp["target_body_sha256"]))
            self.assertEqual(orig, exp)
        self.assertEqual((len(proof["records"]), sum(r["end"] - r["start"] for r in proof["records"])), (46, 79672))

    def test_rejects_changed_bytes(self):
        for r in self.saved["records"]:
            model, code = self.saved["models"][r["model"]], self.code(r)
            fixed = set(f["offset"] + j for f in model["fields"] for j in range(4))
            free = [i for i in range(len(code)) if i not in fixed]
            for at in (free[0], free[len(free) // 2], free[-1]):
                bad = bytearray(code)
                bad[at] ^= 1
                self.assertIsNone(base.match(model, bytes(bad), r["start"], self.image), hex(r["start"]))

    def test_rejects_shifted_calls(self):
        for r in self.saved["records"]:
            model, code = self.saved["models"][r["model"]], self.code(r)
            calls = [f for f in model["fields"] if f.get("role") and f["kind"] == base.PLT32
                     and f["role"] != "_Unwind_Resume"]
            self.assertTrue(calls)
            at, bad = calls[0]["offset"], bytearray(code)
            value = int.from_bytes(code[at:at+4], "little", signed=True) + 1
            bad[at:at+4] = value.to_bytes(4, "little", signed=True)
            self.assertIsNone(base.match(model, bytes(bad), r["start"], self.image), hex(r["start"]))

    def test_frame_layout(self):
        """All readers but the one of 41-byte pairs have the 0x90 frame."""
        other = [r["start"] for r in self.saved["records"] if r["role"] == base.ROOT
                 and bytes.fromhex("4881ec90000000") not in self.code(r)[:32]]
        self.assertEqual(other, [0x3caa540])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-small-map-json-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'build.sh', 'models.rs', 'offline.log', 'pairs/Cargo.toml', 'pairs/src/lib.rs', 'records.json', 'replay.py', 'src/main.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
