"""RE-001 #3906: node #115 base/src/production.rs:125:61 periodic monitor future poll (0x15d5b00)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-production-periodic"
SHARD = ROOT / "research/byte-windows/fp-foundation-production-periodic.json"
INDEX = ROOT / "research/byte-windows.json"


def _load_verify():
    spec = importlib.util.spec_from_file_location(
        "_foundation_production_periodic_115_verify",
        PACKET / "verify.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class FoundationProductionPeriodic115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-production-periodic/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        rows = [
            line.split()
            for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()
            if line.strip()
        ]
        self.assertEqual(len(rows), 8)
        for digest, rel in rows:
            self.assertEqual(_sha(PACKET / rel), digest, rel)

    def test_verify_script_and_controls(self):
        mod = _load_verify()
        self.assertEqual(mod.main([]), 0)

    def test_registered_and_pinned(self):
        shard = json.loads(SHARD.read_text())
        self.assertEqual(len(shard["windows"]), 1)
        win = shard["windows"][0]
        self.assertEqual(win["id"], "node115-foundation-production-periodic-15d5b00")
        self.assertEqual((win["start"], win["end"]), (0x15D5B00, 0x15D5CAE))
        idx = json.loads(INDEX.read_text())
        self.assertIn("research/byte-windows/fp-foundation-production-periodic.json", idx["shards"])
        pins = idx["evidence_sha256"]
        for fname in ("bodies.bin", "records.json"):
            rel = f"research/work-items/RE-001-node115-foundation-production-periodic/{fname}"
            self.assertEqual(pins[rel], _sha(ROOT / rel))


if __name__ == "__main__":
    unittest.main()
