import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = (
    REPO
    / "research"
    / "work-items"
    / "RE-014-node115-u128-remainder-migration-validation"
)
VERIFIER = PACKET / "verify_packet.py"
HASHED = [
    "README.md",
    "cases.json",
    "census.json",
    "checks.txt",
    "plan.json",
    "records.json",
    "verify_packet.py",
]


def rewrite_manifest(packet_dir):
    lines = []
    for name in HASHED:
        digest = hashlib.sha256((packet_dir / name).read_bytes()).hexdigest()
        lines.append("%s  %s\n" % (digest, name))
    (packet_dir / "MANIFEST.sha256").write_text("".join(lines), encoding="utf-8")


class PacketTests(unittest.TestCase):
    def run_verifier(self, packet_dir, repo=None):
        cmd = [
            sys.executable,
            str(packet_dir / "verify_packet.py"),
            "--packet-dir",
            str(packet_dir),
        ]
        if repo is not None:
            cmd += ["--repo", str(repo)]
        return subprocess.run(cmd, text=True, capture_output=True)

    def copy_packet(self, tmp):
        dst = Path(tmp) / "packet"
        shutil.copytree(PACKET, dst)
        return dst

    def test_packet_verifies_with_pinned_repo_census(self):
        result = self.run_verifier(PACKET, repo=REPO)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["repo_census_checked"])
        self.assertEqual(data["failures"], [])

    def test_claimed_boundaries_and_frozen_cases(self):
        plan = json.loads((PACKET / "plan.json").read_text(encoding="utf-8"))
        records = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cases = json.loads((PACKET / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["target_execution"], "not-run")
        self.assertEqual(plan["network"], "not-run")
        self.assertIs(plan["target_bytes_read"], False)
        self.assertIs(plan["no_production_keys"], True)
        self.assertIs(plan["no_gate"], True)
        self.assertIs(plan["selected_candidate"]["old_address_inherited"], False)
        self.assertIs(plan["selected_candidate"]["source_component_activated"], False)
        self.assertEqual(plan["selected_candidate"]["node115_target_coordinate"]["window"],
                         "0x63efd70..0x63efe35")
        self.assertIs(records["target_executed"], False)
        self.assertIs(records["target_bytes_read"], False)
        self.assertIs(records["network_used"], False)
        self.assertIs(records["production_keys_used"], False)
        self.assertIs(records["gate_advanced"], False)
        self.assertIs(records["issue_pr_comment_review_merge_deploy"], False)
        self.assertEqual(records["artifact_availability"]["status"], "blocked")
        self.assertIs(records["artifact_availability"]["is_lfs_pointer"], True)
        self.assertIs(records["migration_decision"]["old_address_inherited"], False)
        for phase in plan["phases"]:
            if phase["status"] == "complete":
                self.assertFalse(phase.get("requires_target_bytes", False))
        statuses = {p["id"]: p["status"] for p in plan["phases"]}
        self.assertEqual(statuses["phase0"], "complete")
        self.assertEqual(statuses["phase0-target-availability"], "blocked")
        self.assertEqual(statuses["phase1"], "not-run")
        self.assertEqual(statuses["phase2"], "not-run")
        self.assertEqual(statuses["phase3"], "complete")
        self.assertEqual(statuses["phase4"], "not-run")
        self.assertEqual(len(cases["cases"]), 18)
        self.assertIs(cases["production_keys_used"], False)
        for case in cases["cases"]:
            self.assertEqual(case["expected"], "not-run")
            self.assertEqual(case["observation"], "not-run")
            self.assertEqual(case["classification"], "pending-phase1")
            n = int(case["n_hex"], 16)
            d = int(case["d_hex"], 16)
            self.assertNotEqual(d, 0)
            self.assertEqual(n % d, int(case["frozen_remainder_hex"], 16))

    def test_manifest_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            data = bytearray((dst / "README.md").read_bytes())
            data[-1] = ord("!") if data[-1] != ord("!") else ord("?")
            (dst / "README.md").write_bytes(bytes(data))
            result = self.run_verifier(dst, repo=REPO)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest digest mismatch", result.stdout)

    def test_census_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            census = json.loads((dst / "census.json").read_text(encoding="utf-8"))
            census["progress_re014"]["row_count"] += 1
            (dst / "census.json").write_text(
                json.dumps(census, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            rewrite_manifest(dst)
            result = self.run_verifier(dst, repo=REPO)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("census.json does not match pinned repo files", result.stdout)

    def test_case_value_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            cases = json.loads((dst / "cases.json").read_text(encoding="utf-8"))
            cases["cases"][0]["frozen_remainder_hex"] = "00000000000000000000000000000001"
            (dst / "cases.json").write_text(
                json.dumps(cases, indent=2) + "\n", encoding="utf-8"
            )
            rewrite_manifest(dst)
            result = self.run_verifier(dst)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("frozen value-rule mismatch", result.stdout)

    def test_old_address_inheritance_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            records = json.loads((dst / "records.json").read_text(encoding="utf-8"))
            records["migration_decision"]["old_address_inherited"] = True
            (dst / "records.json").write_text(
                json.dumps(records, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            rewrite_manifest(dst)
            result = self.run_verifier(dst)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("records old address inheritance must be false", result.stdout)

    def test_no_gate_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            plan = json.loads((dst / "plan.json").read_text(encoding="utf-8"))
            plan["no_gate"] = False
            (dst / "plan.json").write_text(
                json.dumps(plan, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            rewrite_manifest(dst)
            result = self.run_verifier(dst)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("plan must keep no_gate true", result.stdout)

    def test_executable_payload_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            with (dst / "checks.txt").open("ab") as fh:
                fh.write(b"\x7fELF")
            rewrite_manifest(dst)
            result = self.run_verifier(dst)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ELF-like bytes", result.stdout)


if __name__ == "__main__":
    unittest.main()
