import copy
import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO / "research" / "work-items" / "RE-009-i3923-abci-relocations"

sys.path.insert(0, str(REPO / "tools"))
import byte_progress


class TestAbciI3923Relocations115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        res = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    def test_deterministic_check_and_negative_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--check"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("CHECK PASS:", res.stdout)

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        s = comp["summary"]
        nc = comp["negative_controls"]
        self.assertEqual(s["eligible_abci_windows"], 139)
        self.assertEqual(s["upgraded_windows"], 126)
        self.assertEqual(s["full_raw_equal_windows"], 47)
        self.assertEqual(s["accepted_relocations"], 341)
        self.assertEqual(s["rejected_relocations"], 3)
        self.assertEqual(s["raw_equal_gain_bytes"], 1300)
        self.assertEqual(nc["shift_plus_8_tested"], 341)
        self.assertEqual(nc["shift_plus_8_rejected"], 341)
        self.assertEqual(nc["opcode_bitflip_tested"], 126)
        self.assertEqual(nc["opcode_bitflip_rejected"], 126)
        self.assertEqual(nc["reversibility_verified_windows"], 126)
        self.assertEqual(nc["honestly_rejected_trials"], 3)
        self.assertEqual(len(comp["records"]), 126)
        self.assertEqual(sum(1 for r in comp["records"] if r["full_raw_equal"]), 47)

    def test_staged_coverage_and_post_merge_idempotency(self) -> None:
        spec = importlib.util.spec_from_file_location("i3923_relocations", PACKET_DIR / "rebuild.py")
        rebuild = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rebuild)

        reg_path = REPO / "research/byte-windows.json"
        placed_raw, rejected_raw, comp, delta = rebuild.run_placement(REPO, reg_path)
        self.assertEqual(placed_raw, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rejected_raw, (PACKET_DIR / "rejected.bin").read_bytes())

        base = byte_progress.load_registry(REPO, reg_path)
        comps = json.loads((REPO / "research/components.json").read_text(encoding="utf-8"))["components"]
        by_id = {w["id"]: w for w in delta["windows"]}
        merged = copy.deepcopy(base)
        merged["evidence_sha256"].update(delta["evidence_sha256"])
        merged["windows"] = [by_id.get(w["id"], w) for w in base["windows"]]

        stage_dir = REPO / "work/i3923"
        stage_dir.mkdir(parents=True, exist_ok=True)
        staged = stage_dir / "staged-bw-b3-unittest.json"
        staged.write_text(json.dumps(merged), encoding="utf-8")
        try:
            # 1. Full staged coverage validation
            cov = byte_progress.load_coverage(REPO, staged, comps)
            abci = cov["components"]["abci"]
            self.assertGreaterEqual(abci["raw_equal_windows"], 47)
            # RE-009-i3923-catchup-selector-115 records its row of 0x2d25620 as not matching.
            unmatched = {w["id"] for w in cov["windows"] if w["component"] == "abci" and not w["relocation_qualified"]}
            self.assertLessEqual(unmatched, {"node115-i3923-catchup-selector-2d25620"})

            # 2. Post-merge idempotency: running rebuild.py against the ALREADY-merged registry
            #    must reproduce placed.bin, rejected.bin, and comparison.json byte-for-byte!
            env = dict(os.environ)
            env["HL_BYTE_WINDOWS_PATH"] = str(staged)
            res = subprocess.run(
                [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--check"],
                cwd=REPO,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("CHECK PASS:", res.stdout)
        finally:
            staged.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
