"""RE-012 packet: node #115 node-runtime delayed channel builders, wave 33 (unregistered reproduction)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-delayed-builder-wave33"
SPEC = importlib.util.spec_from_file_location("node_runtime_delayed_builder_wave33_verify", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class NodeRuntimeDelayedBuilderWave33(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = json.loads((PACKET / "functions.json").read_text())
        cls.stored = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        _, cls.fresh, cls.target = VERIFY.derive(cls.functions, cls.blob)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-delayed-builder-wave33/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'functions.json', 'model/Cargo.lock', 'model/Cargo.toml', 'model/base/Cargo.toml', 'model/base/src/lib.rs', 'model/hl/Cargo.toml', 'model/hl/src/main.rs', 'model/net_utils/Cargo.toml', 'model/net_utils/src/channel.rs', 'model/net_utils/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/channel.rs', 'model/node/src/lib.rs', 'model/node/src/node.rs', 'model/node/src/senders.rs', 'model/node/src/users.rs', 'offline.log', 'records.json', 'verify.py', 'withdrawn.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_rederive(self):
        self.assertEqual(len(self.stored), len(self.fresh))
        for old, new in zip(self.stored, self.fresh):
            for key, value in new.items():
                self.assertEqual(old[key], value, key)

    def test_numbers(self):
        self.assertEqual((len(self.stored), sum(r["bytes"] for r in self.stored)), (2, 1764))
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

    def test_withdrawn_not_registered_here(self):
        withdrawn = json.loads((PACKET / "withdrawn.json").read_text())["windows"]
        self.assertEqual([int(w["start"], 16) for w in withdrawn], [r["start"] for r in self.stored][::-1])
        for shard in json.loads((ROOT / "research/byte-windows.json").read_text())["shards"]:
            for w in json.loads((ROOT / shard).read_text())["windows"]:
                self.assertNotIn("delayed-builder-wave33", json.dumps(w))


if __name__ == "__main__":
    unittest.main()
