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
PACKET = REPO_ROOT / "research/work-items/RE-009-node115-exchange-rmp-writer-boundary"
VERIFY_PATH = PACKET / "verify_packet.py"

spec = importlib.util.spec_from_file_location("re009_exchange_rmp_verify_packet", VERIFY_PATH)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def refresh_manifest(packet_dir: Path) -> None:
    lines = []
    for name in verify.PACKET_FILES:
        digest = hashlib.sha256((packet_dir / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}")
    (packet_dir / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


class Re009ExchangeRmpWriterPacketTest(unittest.TestCase):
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
        self.assertEqual(result["evidence_files_checked"], 11)
        self.assertEqual(result["snapshot_evidence_files"], 2)
        self.assertEqual(result["byte_window_files_checked"],
                         1 + len(list((REPO_ROOT / "research/byte-windows").glob("*.json"))))
        self.assertEqual(result["registry_overlaps"], 1)
        self.assertEqual(result["verified_successors"], 1)
        # An LFS pointer where LFS was not fetched; the authenticated target ELF where it was (CI).
        self.assertIn(result["artifact_kind"], ("git_lfs_pointer", "elf"))
        self.assertEqual(result["artifact_available"], result["artifact_kind"] == "elf")

    def test_live_writer_exception_rejects_altered_and_duplicate_windows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard = root / verify.SUCCESSOR
            shard.parent.mkdir(parents=True)
            registry = root / "research/byte-windows.json"
            registry.write_text(json.dumps({"windows": [], "shards": [verify.SUCCESSOR]}, sort_keys=True))
            data = json.loads((REPO_ROOT / verify.SUCCESSOR).read_text())
            row = data["windows"][0]
            reviewed = row["prior_candidate"]
            paths = row["source"]["path"], reviewed["source"]["path"], reviewed["evidence"]
            for path in paths:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO_ROOT / path, root / path)
            shard.write_text(json.dumps(data, sort_keys=True))
            self.assertEqual(verify.verify_windows(root)["verified_successors"], 1)
            for changed in (dict(row, component="other"), dict(row, start=row["start"] + 1),
                            dict(row, target_body_sha256="0" * 64), dict(row, prior_candidate=None),
                            dict(row, prior_candidate=dict(reviewed, label="other")), dict(row, relocations={})):
                shard.write_text(json.dumps({"windows": [changed]}, sort_keys=True))
                with self.assertRaisesRegex(verify.VerificationError, "overlap detected"):
                    verify.verify_windows(root)
            shard.write_text(json.dumps({"windows": [row, row]}, sort_keys=True))
            with self.assertRaisesRegex(verify.VerificationError, "overlap detected"):
                verify.verify_windows(root)
            shard.write_text(json.dumps(data, sort_keys=True))
            other = shard.with_name("other.json")
            other.write_text(json.dumps(data, sort_keys=True))
            with self.assertRaisesRegex(verify.VerificationError, "overlap detected"):
                verify.verify_windows(root)
            other.unlink()
            for path in paths:
                (root / path).write_bytes(bytes(7009))
                with self.assertRaisesRegex(verify.VerificationError, "digest mismatch"):
                    verify.verify_windows(root)
                shutil.copyfile(REPO_ROOT / path, root / path)

    def test_live_writer_exception_requires_one_matching_progress_row(self) -> None:
        census = json.loads((PACKET / "census.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "docs/PROGRESS.md"
            path.parent.mkdir()
            path.write_text(verify.SUCCESSOR_ROW)
            verify.verify_progress(root, census, None, True)
            for text in ("", verify.SUCCESSOR_ROW.replace("7,009/", "6,239/"),
                         verify.SUCCESSOR_ROW + "\n" + verify.SUCCESSOR_ROW,
                         verify.SUCCESSOR_ROW + "\n| [RE-009-extra](x) | covers 0x3c13960 |"):
                path.write_text(text)
                with self.assertRaises(verify.VerificationError):
                    verify.verify_progress(root, census, None, True)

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
            census["progress_census"]["re009_rows_0x3c13960"] = 1
            path.write_text(json.dumps(census, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "zero RE-009 rows naming 0x3c13960"):
                verify.verify_packet(packet, None)

    def test_census_registered_window_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "census.json"
            census = json.loads(path.read_text(encoding="utf-8"))
            census["registered_window_census"]["registered_window_for_3c13960"] = True
            path.write_text(json.dumps(census, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "no registered window for 0x3c13960"):
                verify.verify_packet(packet, None)

    def test_census_overlap_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "census.json"
            census = json.loads(path.read_text(encoding="utf-8"))
            census["overlap_checks"]["open_prs_overlapping_this_packet"] = 1
            path.write_text(json.dumps(census, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "overlap with open PRs"):
                verify.verify_packet(packet, None)

    def test_case_claim_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "cases.json"
            cases = json.loads(path.read_text(encoding="utf-8"))
            cases["cases"][0]["status"] = "passed"
            path.write_text(json.dumps(cases, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "not_run"):
                verify.verify_packet(packet, None)

    def test_record_output_injection_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "records.json"
            records = json.loads(path.read_text(encoding="utf-8"))
            records["records"][0]["outputs"] = ["fabricated"]
            path.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "prohibited outputs"):
                verify.verify_packet(packet, None)

    def test_authorization_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "plan.json"
            plan = json.loads(path.read_text(encoding="utf-8"))
            plan["authorization"]["target_execution"] = "authorized"
            path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "not_authorized"):
                verify.verify_packet(packet, None)

    def test_function_boundary_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "plan.json"
            plan = json.loads(path.read_text(encoding="utf-8"))
            plan["function_boundary"]["size_bytes"] = 7008
            path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "FDE size/hash mismatch"):
                verify.verify_packet(packet, None)

    def test_target_digest_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            path = packet / "records.json"
            records = json.loads(path.read_text(encoding="utf-8"))
            records["target"]["expected_sha256"] = "0" * 64
            path.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n", encoding="utf-8")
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

    def test_live_progress_row_naming_the_fde_rejected(self) -> None:
        census = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs/PROGRESS.md").write_text(
                "| [RE-009-x](x) | covers 0x3c13960 |\n", encoding="utf-8")
            with self.assertRaisesRegex(verify.VerificationError, "rows_0x3c13960; the boundary gap"):
                verify.verify_progress(root, census, None)
            (root / "docs/PROGRESS.md").write_text("| [RE-009-x](x) | other |\n", encoding="utf-8")
            verify.verify_progress(root, census, None)

    def test_progress_snapshot_is_pinned_to_the_census_commit(self) -> None:
        census = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        # Shallow clone: no history, the snapshot digest cannot be re-read and is not compared.
        original = verify.snapshot_blob
        verify.snapshot_blob = lambda *args: None
        try:
            result = verify.verify_repo_evidence(REPO_ROOT, census)
        finally:
            verify.snapshot_blob = original
        self.assertEqual(result["snapshot_evidence_verified"], 0)
        # With history, a different committed blob is rejected.
        verify.snapshot_blob = lambda *args: b"other bytes\n"
        try:
            with self.assertRaisesRegex(verify.VerificationError, "snapshot evidence hash mismatch"):
                verify.verify_repo_evidence(REPO_ROOT, census)
        finally:
            verify.snapshot_blob = original
        # A snapshot entry must name the census commit.
        for item in census["evidence_files"]:
            if item["path"] == "docs/PROGRESS.md":
                item["snapshot_commit"] = "0" * 40
        with self.assertRaisesRegex(verify.VerificationError, "must name the census commit"):
            verify.verify_repo_evidence(REPO_ROOT, census)


if __name__ == "__main__":
    unittest.main()
