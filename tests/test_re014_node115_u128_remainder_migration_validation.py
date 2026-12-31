import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests"))
import pinned_tree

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
# census.json counts files of this commit; later commits change those counts.
CENSUS_COMMIT = "15351440b8da18fdc752332db4df876ce3c39193"
# Everything build_census reads, including paths it must find absent.
CENSUS_PATHS = [
    "artifacts/node/115/hl-node",
    "docs/COMPONENTS.md",
    "docs/PROGRESS.md",
    "docs/TASKS.md",
    "research/migration.json",
    "research/work-items/RE-002-node115-u128-division-source/",
    "research/work-items/RE-002-node115-umodti3-source-build/",
    "research/work-items/RE-004-u128-remainder-94/",
    "research/work-items/RE-014-",
    "src/node115-u128-",
    "src/node94-u128-",
]
CENSUS_MISMATCH = "census.json does not match pinned repo files"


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

    def mutate_census(self, packet_dir):
        census = json.loads((packet_dir / "census.json").read_text(encoding="utf-8"))
        census["progress_re014"]["row_count"] += 1
        (packet_dir / "census.json").write_text(
            json.dumps(census, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        rewrite_manifest(packet_dir)

    def test_packet_verifies(self):
        result = self.run_verifier(PACKET)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["manifest_entries"], len(HASHED))
        self.assertEqual(data["failures"], [])

    def test_packet_verifies_with_pinned_repo_census(self):
        if not pinned_tree.commit_available(CENSUS_COMMIT):
            self.skipTest("census commit %s is not in this shallow clone" % CENSUS_COMMIT)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            pinned_tree.extract(CENSUS_COMMIT, CENSUS_PATHS, repo)
            result = self.run_verifier(PACKET, repo=repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            data = json.loads(result.stdout)
            self.assertTrue(data["ok"])
            self.assertTrue(data["repo_census_checked"])
            self.assertEqual(data["failures"], [])

            dst = self.copy_packet(tmp)
            self.mutate_census(dst)
            result = self.run_verifier(dst, repo=repo)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(CENSUS_MISMATCH, json.loads(result.stdout)["failures"])

    def test_current_tree_keeps_the_migration_boundary(self):
        census = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        for path in (
            "src/node94-u128-remainder",
            "src/node94-u128-division",
            "src/node115-u128-remainder",
            "research/work-items/RE-004-u128-remainder-94",
        ):
            self.assertFalse((REPO / path).exists(), path)
        for path in (
            "research/work-items/RE-002-node115-u128-division-source/README.md",
            "research/work-items/RE-002-node115-umodti3-source-build/README.md",
        ):
            digest = hashlib.sha256((REPO / path).read_bytes()).hexdigest()
            self.assertEqual(digest, census["source_files"][path]["sha256"], path)
        migration = json.loads((REPO / "research/migration.json").read_text(encoding="utf-8"))
        self.assertEqual(migration["target_sha256"], census["target"]["sha256"])
        self.assertIn("u128-remainder", migration["unmatched_migration_candidates"])
        tasks = (REPO / "docs/TASKS.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual([line for line in tasks if "| RE-014 |" in line],
                         [row["text"] for row in census["tasks_re014_rows"]])
        progress = set((REPO / "docs/PROGRESS.md").read_text(encoding="utf-8").splitlines())
        for row in census["progress_re014"]["selected_anchor_rows"]:
            self.assertIn(row["text"], progress)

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
            result = self.run_verifier(dst)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest digest mismatch", result.stdout)

    def test_census_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            self.mutate_census(dst)
            result = self.run_verifier(dst)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("census RE-014 progress/anchors mismatch", result.stdout)

    def test_census_comparison_rejects_a_mutation(self):
        # A small tree drives the repository comparison without the census commit.
        census = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            for path in census["source_files"]:
                (repo / path).parent.mkdir(parents=True, exist_ok=True)
                if path == "artifacts/node/115/hl-node":
                    (repo / path).write_text(
                        "version %s\noid sha256:%s\nsize %d\n" % (
                            census["artifact"]["pointer_version"],
                            census["target"]["sha256"], census["target"]["size"]),
                        encoding="ascii")
                elif path == "docs/PROGRESS.md":
                    rows = census["progress_re014"]["selected_anchor_rows"]
                    (repo / path).write_text(
                        "".join(row["text"] + "\n" for row in rows), encoding="utf-8")
                else:
                    shutil.copyfile(REPO / path, repo / path)
            dst = self.copy_packet(tmp)
            emitted = subprocess.run(
                [sys.executable, str(VERIFIER), "--repo", str(repo),
                 "--emit-census", str(dst / "census.json")],
                text=True, capture_output=True)
            self.assertEqual(emitted.returncode, 0, emitted.stdout + emitted.stderr)
            pointer = json.loads((dst / "census.json").read_text(encoding="utf-8"))["artifact"]
            self.assertEqual(pointer, census["artifact"])
            rewrite_manifest(dst)

            def census_failures():
                failures = json.loads(self.run_verifier(dst, repo=repo).stdout)["failures"]
                return [f for f in failures
                        if f == CENSUS_MISMATCH or f.startswith("census reproduction error")]

            self.assertEqual(census_failures(), [])
            self.mutate_census(dst)
            self.assertEqual(census_failures(), [CENSUS_MISMATCH])

    def test_case_value_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = self.copy_packet(tmp)
            cases = json.loads((dst / "cases.json").read_text(encoding="utf-8"))
            cases["cases"][0]["frozen_remainder_hex"] = "00000000000000000000000000000001"
            (dst / "cases.json").write_text(
                json.dumps(cases, indent=2, sort_keys=True) + "\n", encoding="utf-8"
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
