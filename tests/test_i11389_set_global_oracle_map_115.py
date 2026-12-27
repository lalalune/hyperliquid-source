"""Replay and registry checks for RE-002-i11389-set-global-oracle-map-p08 (0x2274810, 0x419a340)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-set-global-oracle-map-p08"
sys.path.insert(0, str(ROOT / "tools"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SetGlobalOracleMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rb = load("set_global_oracle_map_rebuild_test", PACKET / "rebuild.py")
        cls.report = json.loads((PACKET / "comparison.json").read_text())
        cls.code = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-set-global-oracle-map-p08/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'comparison.json', 'control.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'rebuild.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_replay(self):
        image = self.rb.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
        self.rb.replay(image, self.code, self.report)
        starts = [r["start"] for r in self.report["records"]]
        self.assertEqual(starts, [0x2274810, 0x419A340])
        self.assertEqual(sum(r["end"] - r["start"] for r in self.report["records"]), 1254)
        self.assertEqual(sum(r["raw_equal_bytes"] for r in self.report["records"]), 1198)

    def test_flipped_body_byte_fails(self):
        r = self.report["records"][0]
        masked = set(f["offset"] + i for f in r["relocations"] for i in range(4))
        at = next(i for i in range(40, 600) if i not in masked)
        body = bytearray(self.code)
        body[r["source_offset"] + at] ^= 1
        image = self.rb.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
        with self.assertRaises(ValueError):
            self.rb.replay(image, bytes(body), self.report)

    def test_registered_rows_equal_the_packet(self):
        import byte_progress
        want = self.rb.windows(self.report)
        ids = set(w["id"] for w in want)
        rows = [w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"] in ids]
        self.assertEqual(len(rows), 2)
        got = dict((w["id"], dict((a, b) for a, b in w.items() if a != "prior_candidate")) for w in rows)
        for w in want:
            self.assertEqual(got[w["id"]], w)

    def test_log_records_negative_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("control same-elements: target 0x2274810 627 B reached by an equal body: False", log)
        self.assertIn("control units-16: target 0x2274810 627 B reached by an equal body: False", log)
        self.assertIn("functions 2 bytes 1254 distinct bodies 1 raw-equal bytes 1198", log)


if __name__ == "__main__":
    unittest.main()
