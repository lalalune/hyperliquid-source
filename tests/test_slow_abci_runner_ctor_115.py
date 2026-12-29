"""RE-012 packet: node 115 slow ABCI runner constructor 0x5649680 (partial; no window)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-slow-abci-runner-ctor"
SPEC = importlib.util.spec_from_file_location("slow_abci_runner_ctor_compare", PACKET / "compare.py")
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)


class SlowAbciRunnerCtor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = json.loads((PACKET / "model.json").read_text())["models"]
        cls.stored = json.loads((PACKET / "result.json").read_text())["results"]
        cls.fresh = [COMPARE.compare(m, c) for m, c in zip(cls.models, COMPARE.CASES["cases"])]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-slow-abci-runner-ctor/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/boundary/Cargo.toml', 'harness/boundary/src/lib.rs', 'harness/src/main.rs', 'harness/src/runner.rs', 'harness/src/slow.rs', 'model.json', 'offline.log', 'records.json', 'result.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay(self):
        self.assertEqual(self.fresh, self.stored)
        body, rec = COMPARE.records(self.models, self.fresh)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), body)
        self.assertEqual(json.loads((PACKET / "records.json").read_text()), rec)

    def test_numbers(self):
        r = self.stored[0]
        self.assertEqual((r["target_bytes"], r["model_bytes"]), (1899, 1896))
        self.assertEqual((r["relocation_fields"], r["unaligned_fields"], r["bound_fields_agree"]), (53, 5, 46))
        self.assertEqual([f["offset"] for f in r["bound_fields_disagree"]], [1752, 1839])
        self.assertFalse(r["cfi_equal"])

    def test_not_registered(self):
        for f in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(f.read_text()).get("windows", []):
                if w.get("target") == "node115":
                    self.assertFalse(w["start"] <= 0x5649680 < w["end"] and "slow-abci-runner-ctor" in json.dumps(w), f.name)


if __name__ == "__main__":
    unittest.main()
