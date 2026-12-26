import hashlib
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORK = ROOT / "research" / "work-items" / "RE-011-node115-agy-evm-b1"
SHARD = ROOT / "research" / "byte-windows" / "agy-evm-b1.json"


def _load_verify():
    spec = importlib.util.spec_from_file_location("agy_evm_b1_verify", WORK / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestAgyEvmB1Node115(unittest.TestCase):
    def test_recorded_windows_and_controls(self):
        v = _load_verify()
        rec = json.loads((WORK / "records.json").read_text())
        body = (WORK / "body.bin").read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["body_bin_sha256"])
        self.assertEqual(len(rec["records"]), 4)
        self.assertEqual(sum(r["length"] for r in rec["records"]), 1190)

        image = v.Image((ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes())
        bodies = v.load_recorded(rec)
        rebuilt = v.build_records(image, bodies)
        self.assertEqual(rebuilt, rec)
        for r in rebuilt["records"]:
            self.assertTrue(r["relocation_qualified"])
            self.assertEqual(r["non_relocation_bytes"], r["length"] - r["relocation_bytes"])
        v.run_controls(image, bodies)

    def test_manifest_offline_lockfile_and_registry(self):
        manifest_lines = [
            line.strip()
            for line in (WORK / "MANIFEST.sha256").read_text().splitlines()
            if line.strip()
        ]
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in manifest_lines}, {'README.md', 'verify.py', 'body.bin', 'records.json', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/src/main.rs', 'harness/helper/Cargo.toml', 'harness/helper/src/lib.rs'})
        for line in manifest_lines:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((WORK / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"manifest mismatch for {rel}")

        lock_text = (WORK / "harness" / "Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text)

        shard = json.loads(SHARD.read_text())
        self.assertEqual(len(shard["windows"]), 3)
        for w in shard["windows"]:
            self.assertEqual(w["component"], "evm")
            self.assertEqual(w["target"], "node115")
            self.assertNotIn("dependency", w)

        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        registry = byte_progress.load_registry(ROOT)
        starts = [w["start"] for w in registry["windows"] if w["target"] == "node115"]
        self.assertEqual(len(starts), len(set(starts)), "duplicate node115 window start")
        our_ids = {w["id"] for w in shard["windows"]}
        reg_ids = {w["id"] for w in registry["windows"]}
        self.assertTrue(our_ids.issubset(reg_ids))


if __name__ == "__main__":
    unittest.main()
