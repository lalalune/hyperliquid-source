"""Pure-stdlib verification tests for node #115 info-api Batch 3 (2 complete FDEs, 4,849 B)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-agy-infoapi-batch3"
SHARD = "research/byte-windows/agy-infoapi-batch3.json"
NODE = ROOT / "artifacts/node/115/hl-node"


def load_verify():
    spec = importlib.util.spec_from_file_location("agy_infoapi_b3_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAgyInfoApiBatch3Node115(unittest.TestCase):
    def test_manifest_and_pins(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-agy-infoapi-batch3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/lib.rs', 'harness/src/lock.rs', 'harness/src/main.rs', 'harness/src/model.rs', 'harness/src/reads.rs', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        listed = set()
        for line in manifest.read_text().splitlines():
            digest, rel = line.split("  ", 1)
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        expected = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(listed, expected)

        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD, reg["shards"])
        for rel in (
            SHARD,
            "research/work-items/RE-012-node115-agy-infoapi-batch3/bodies.bin",
            "research/work-items/RE-012-node115-agy-infoapi-batch3/records.json",
        ):
            self.assertEqual(
                reg["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
                rel,
            )

        shard_doc = json.loads((ROOT / SHARD).read_text())
        self.assertEqual(len(shard_doc["windows"]), 2)
        for w in shard_doc["windows"]:
            self.assertNotIn("dependency", w)
            self.assertEqual(w["component"], "info-api")

    @unittest.skipUnless(NODE.exists(), "node #115 binary unavailable")
    def test_replay_and_controls(self):
        v = load_verify()
        node = v.Node()
        rec, fs = v.load()
        self.assertEqual(len(rec["models"]), 2)
        self.assertEqual(sum(m["bytes"] for m in rec["models"]), 4849)
        v.replay(node, rec, fs)
        v.controls(node)

    @unittest.skipUnless(NODE.exists(), "node #115 binary unavailable")
    def test_byte_progress_load_coverage(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        shard_doc = json.loads((ROOT / SHARD).read_text())
        needed = {
            SHARD,
            "research/work-items/RE-012-node115-agy-infoapi-batch3/bodies.bin",
            "research/work-items/RE-012-node115-agy-infoapi-batch3/records.json",
        }
        for w in shard_doc["windows"]:
            needed.add(w["evidence"])
            needed.add(w["source"]["path"])
            if w.get("relocations"):
                needed.add(w["relocations"]["path"])
        mini = {
            "schema_version": reg["schema_version"],
            "targets": reg["targets"],
            "shards": [SHARD],
            "evidence_sha256": {rel: reg["evidence_sha256"][rel] for rel in sorted(needed)},
        }
        tmp_rel = "work/tmp_agy_infoapi_b3_reg.json"
        tmp_path = ROOT / tmp_rel
        tmp_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            tmp_path.write_text(json.dumps(mini))
            comps = json.loads((ROOT / "research/components.json").read_text())["components"]
            cov = byte_progress.load_coverage(ROOT, tmp_rel, comps)
            self.assertEqual(len(cov["windows"]), 2)
            for w in cov["windows"]:
                self.assertTrue(w["relocation_qualified"], w["id"])
                self.assertEqual(w["equal_non_relocation_bytes"], w["non_relocation_bytes"], w["id"])
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
