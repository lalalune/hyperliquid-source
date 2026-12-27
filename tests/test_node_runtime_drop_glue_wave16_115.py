"""RE-012 packet: node #115 node-runtime drop glue, wave 16, against the compiled layout model."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-drop-glue-wave16"
SPEC = importlib.util.spec_from_file_location("node_runtime_drop_glue_wave16_verify", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class NodeRuntimeDropGlueWave16(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = json.loads((PACKET / "functions.json").read_text())
        cls.stored = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        _, cls.fresh, cls.target = VERIFY.derive(cls.functions, cls.blob)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-drop-glue-wave16/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'functions.json', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/main.rs', 'model/up/Cargo.toml', 'model/up/src/lib.rs', 'negatives.log', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_rederive(self):
        self.assertEqual(len(self.stored), len(self.fresh))
        for old, new in zip(self.stored, self.fresh):
            for key, value in new.items():
                self.assertEqual(old[key], value, key)

    def test_numbers(self):
        self.assertEqual((len(self.stored), sum(r["bytes"] for r in self.stored)), (18, 4158))
        for r in self.stored:
            self.assertTrue(r["lsda_equal"])
            self.assertEqual(len(r["operand_pairs"]), len(set(r["operand_pairs"].values())))
            self.assertEqual(set(r["operand_pairs"]), set(r["target_destinations"]))

    def test_changed_bytes_rejected(self):
        expected = sum(r["non_relocation_bytes"] for r in self.fresh)
        self.assertEqual(VERIFY.controls(self.fresh, self.blob, self.target), expected)
        bad = bytearray(self.blob)
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            VERIFY.derive(self.functions, bytes(bad))

    def test_registered_windows(self):
        windows = dict()
        for shard in json.loads((ROOT / "research/byte-windows.json").read_text())["shards"]:
            for w in json.loads((ROOT / shard).read_text())["windows"]:
                if w["target"] == "node115":
                    windows.setdefault(w["start"], []).append(unfilled(w, DEPENDENCY_WAVES))
        # 0x5621630 was registered by another packet first, so this packet holds the other 17.
        for r in self.stored:
            w, = windows[r["start"]]
            self.assertEqual(w["end"], r["end"])
            if r["start"] == 0x5621630:
                continue
            self.assertTrue(w["id"].startswith("node115-nr-drop16-"))
            self.assertEqual(w["component"], r["component"])
            self.assertEqual(w.get("dependency"), r.get("dependency"))
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
