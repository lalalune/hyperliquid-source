"""Replay of RE-002-node115-alt-btree-removal-company (bulk_push bodies that need a removal caller)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alt-btree-removal-company"
TOOL = ROOT / "research/work-items/RE-008-alt-state-decoders/census.py"


def load():
    spec = importlib.util.spec_from_file_location("alt_btree_removal_company_115", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = PACKET
    return mod


class RemovalCompany(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-alt-btree-removal-company/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'control.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/bridge.rs', 'harness/l/src/lib.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_windows(self):
        got = sorted((w["start"], w["end"] - w["start"]) for w in self.doc["windows"])
        self.assertEqual(got, [(0x1d3e0d0, 1673), (0x35479c0, 1714), (0x4cc6a70, 1673)])
        self.assertTrue(all(w["component"] == "foundation" and w["dependency"] == "rust-alloc" for w in self.doc["windows"]))
        self.assertTrue(all("bulk_push" in w["symbol"] for w in self.doc["windows"]))

    def test_registered_once(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = [w for s in index["shards"] for w in json.loads((ROOT / s).read_text())["windows"]
                if w["id"].startswith("node115-alt-btrm-")]
        self.assertEqual(sorted(w["start"] for w in rows), [0x1d3e0d0, 0x35479c0, 0x4cc6a70])

    def test_log_states_the_control(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 3 windows 5060 bytes 4784 raw-equal", log)
        for size in ("2667 B", "2439 B"):        # control harness: bulk_steal_left inlined
            self.assertIn("probe bulk_push " + size, log)
        self.assertEqual(log.count("calls bulk_steal_left: False"), 2)
        self.assertEqual(log.count("calls bulk_steal_left: True"), 2)


if __name__ == "__main__":
    unittest.main()
