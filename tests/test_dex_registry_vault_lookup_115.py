"""RE-007 #3920. Replay the lower vault wrapper and reject masked redirects."""
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-dex-registry-vault-lookup"
spec = importlib.util.spec_from_file_location("vault_lookup", PACKET / "verify.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class VaultLookup(unittest.TestCase):
    def test_registered_caller(self):
        data = probe.BINARY_PATH.read_bytes()
        self.assertEqual(probe.digest(data), probe.EXPECTED_BINARY_SHA256)
        target = probe.target_checks(probe.ELFFile(io.BytesIO(data)), probe.load_fde_map())
        reg = probe.bp.load_registry(ROOT)
        reg["windows"] = [w for w in reg["windows"] if w["target"] == "node115"
                          and w["start"] < probe.END and w["end"] > probe.START]
        window, = reg["windows"]
        self.assertEqual(window["id"], probe.ID)
        # Recompare only this interval with the repository comparator.
        paths = {window["source"]["path"], window["evidence"]}
        if "relocations" in window:
            paths.add(window["relocations"]["path"])
        reg["evidence_sha256"] = {p: reg["evidence_sha256"][p] for p in paths}
        components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            path = Path(tmp) / "window.json"
            path.write_text(json.dumps(reg, sort_keys=True))
            row, = probe.bp.load_coverage(ROOT, path.relative_to(ROOT), components)["windows"]
        self.assertEqual(row["bytes"], 777)
        self.assertGreaterEqual(row["raw_equal_bytes"], 715)
        self.assertGreaterEqual(row["equal_non_relocation_bytes"], 713)
        self.assertTrue(row["relocation_qualified"])
        doc = json.loads((PACKET / "records.json").read_bytes())
        probe.controls((PACKET / "body.bin").read_bytes(), target, doc["relocations"])
