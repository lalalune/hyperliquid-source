import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET = REPO_ROOT / "research/work-items/RE-010-node115-reply-dispatcher-boundary"
VERIFY_PATH = PACKET / "verify_packet.py"

spec = importlib.util.spec_from_file_location("re010_reply_dispatcher_verify_packet", VERIFY_PATH)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def refresh_manifest(packet_dir: Path) -> None:
    lines = []
    for name in verify.PACKET_FILES:
        digest = hashlib.sha256((packet_dir / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}")
    (packet_dir / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


class Re010ReplyDispatcherPacketTest(unittest.TestCase):
    def copy_packet(self, tmp: str) -> Path:
        destination = Path(tmp) / "packet"
        shutil.copytree(PACKET, destination)
        return destination

    def test_current_repo_packet_verifies(self) -> None:
        result = verify.verify_packet(PACKET, REPO_ROOT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["manifest_entries"], 7)
        self.assertEqual(result["fixtures"], 12)
        self.assertEqual(result["not_run"], 12)
        self.assertFalse(result["execution_authorized"])
        self.assertEqual(result["evidence_files_checked"], 14)
        self.assertEqual(result["byte_window_files_checked"], 363)
        self.assertEqual(result["registry_overlaps"], 0)
        self.assertEqual(result["artifact_kind"], "git_lfs_pointer")
        self.assertFalse(result["artifact_available"])

    def test_standalone_copy_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            result = verify.verify_packet(packet, None)
            self.assertTrue(result["ok"])
            self.assertFalse(result["repo_evidence_verified"])
            completed = subprocess.run(
                [sys.executable, str(packet / "verify_packet.py"), "--json"],
                cwd=tmp,
                check=True,
                capture_output=True,
                text=True,
            )
            payload = json.loads(completed.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["manifest_entries"], 7)
            self.assertFalse(payload["execution_authorized"])

    def test_manifest_byte_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            with (packet / "README.md").open("ab") as handle:
                handle.write(b"x")
            with self.assertRaisesRegex(verify.VerificationError, "manifest digest mismatch"):
                verify.verify_packet(packet, None)

    def test_manifest_missing_entry_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            lines = (packet / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            (packet / "MANIFEST.sha256").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(verify.VerificationError, "7 packet files"):
                verify.verify_packet(packet, None)

    def test_census_progress_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "census.json"
            census = json.loads(path.read_text(encoding="utf-8"))
            census["progress_census"]["re010_rows_0x36aec00"] = 1
            path.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "zero rows naming 0x36aec00"):
                verify.verify_packet(packet, None)

    def test_work_item_census_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "census.json"
            census = json.loads(path.read_text(encoding="utf-8"))
            census["work_item_census"]["dirs_with_dedicated_36aec00_packet"] = 1
            path.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "dedicated-packet count must be zero"):
                verify.verify_packet(packet, None)

    def test_census_registered_window_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "census.json"
            census = json.loads(path.read_text(encoding="utf-8"))
            census["registered_window_census"]["registered_window_for_36aec00"] = True
            path.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "registered-window data mismatch"):
                verify.verify_packet(packet, None)

    def test_census_overlap_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "census.json"
            census = json.loads(path.read_text(encoding="utf-8"))
            census["overlap_checks"]["open_prs_overlapping_this_packet"] = 1
            path.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "overlap with open PRs"):
                verify.verify_packet(packet, None)

    def test_case_claim_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "cases.json"
            cases = json.loads(path.read_text(encoding="utf-8"))
            cases["cases"][0]["status"] = "passed"
            path.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "not_run"):
                verify.verify_packet(packet, None)

    def test_record_output_injection_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "records.json"
            records = json.loads(path.read_text(encoding="utf-8"))
            records["records"][0]["outputs"] = ["fabricated"]
            path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "prohibited outputs"):
                verify.verify_packet(packet, None)

    def test_authorization_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "plan.json"
            plan = json.loads(path.read_text(encoding="utf-8"))
            plan["authorization"]["target_execution"] = "authorized"
            path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "not_authorized"):
                verify.verify_packet(packet, None)

    def test_function_boundary_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "plan.json"
            plan = json.loads(path.read_text(encoding="utf-8"))
            plan["function_boundary"]["size_bytes"] = 866
            path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "FDE size/hash mismatch"):
                verify.verify_packet(packet, None)

    def test_arm_table_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "records.json"
            records = json.loads(path.read_text(encoding="utf-8"))
            records["static_observations"]["success_arms"][0]["shape"] = "invented"
            path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "records success arm table mismatch"):
                verify.verify_packet(packet, None)

    def test_target_digest_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "records.json"
            records = json.loads(path.read_text(encoding="utf-8"))
            records["target"]["expected_sha256"] = "0" * 64
            path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "records target digest mismatch"):
                verify.verify_packet(packet, None)

    def test_artifact_elf_and_pointer_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_elf = Path(tmp) / "fake-elf"
            fake_elf.write_bytes(b"\x7fELF" + b"\x00" * 128)
            with self.assertRaisesRegex(verify.VerificationError, "ELF artifact rejected"):
                verify.inspect_artifact(fake_elf)

            wrong_pointer = Path(tmp) / "wrong-pointer"
            wrong_pointer.write_text(
                "version https://git-lfs.github.com/spec/v1\n"
                f"oid sha256:{'1' * 64}\n"
                f"size {verify.TARGET_SIZE}\n",
                encoding="ascii",
            )
            with self.assertRaisesRegex(verify.VerificationError, "Git LFS pointer rejected"):
                verify.inspect_artifact(wrong_pointer)

            garbage = Path(tmp) / "garbage"
            garbage.write_bytes(b"not an artifact\n")
            with self.assertRaisesRegex(verify.VerificationError, "artifact rejected"):
                verify.inspect_artifact(garbage)

            good_pointer = Path(tmp) / "good-pointer"
            good_pointer.write_text(
                "version https://git-lfs.github.com/spec/v1\n"
                f"oid sha256:{verify.TARGET_SHA256}\n"
                f"size {verify.TARGET_SIZE}\n",
                encoding="ascii",
            )
            observed = verify.inspect_artifact(good_pointer)
            self.assertEqual(observed["kind"], "git_lfs_pointer")
            self.assertFalse(observed["available"])


if __name__ == "__main__":
    unittest.main()
