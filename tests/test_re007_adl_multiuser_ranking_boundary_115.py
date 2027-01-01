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
PACKET = REPO_ROOT / "research/work-items/RE-007-node115-adl-multiuser-ranking-boundary"
VERIFY_PATH = PACKET / "verify_packet.py"

spec = importlib.util.spec_from_file_location("re007_adl_ranking_verify_packet", VERIFY_PATH)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def refresh_manifest(packet_dir: Path) -> None:
    lines = []
    for name in verify.PACKET_FILES:
        digest = hashlib.sha256((packet_dir / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}")
    (packet_dir / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


class Re007AdlRankingPacketTest(unittest.TestCase):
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
        self.assertEqual(result["evidence_files_checked"], 6)
        self.assertEqual(result["snapshot_evidence_files"], 3)
        self.assertGreater(result["byte_window_files_checked"], 1)
        # An LFS pointer where LFS was not fetched; the authenticated target ELF where it was (CI).
        self.assertIn(result["artifact_kind"], ("git_lfs_pointer", "elf"))
        self.assertEqual(result["artifact_available"], result["artifact_kind"] == "elf")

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

    def test_census_semantic_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            census_path = packet / "census.json"
            census = json.loads(census_path.read_text(encoding="utf-8"))
            census["progress_census"]["re007_rows_0x446c200"] = 1
            census_path.write_text(json.dumps(census, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "zero RE-007 rows naming 0x446c200"):
                verify.verify_packet(packet, None)

    def test_case_claim_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            cases_path = packet / "cases.json"
            cases = json.loads(cases_path.read_text(encoding="utf-8"))
            cases["cases"][0]["status"] = "passed"
            cases_path.write_text(json.dumps(cases, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "not_run"):
                verify.verify_packet(packet, None)

    def test_authorization_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            plan_path = packet / "plan.json"
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            plan["authorization"]["target_execution"] = "authorized"
            plan_path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            refresh_manifest(packet)
            with self.assertRaisesRegex(verify.VerificationError, "not_authorized"):
                verify.verify_packet(packet, None)

    def test_target_digest_mutation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            packet = self.copy_packet(tmp)
            records_path = packet / "records.json"
            records = json.loads(records_path.read_text(encoding="utf-8"))
            records["target"]["expected_sha256"] = "0" * 64
            records_path.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n", encoding="utf-8")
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
                "| [RE-007-x](x) | covers 0x446c200 |\n", encoding="utf-8")
            with self.assertRaisesRegex(verify.VerificationError, "re007_rows_0x446c200; the boundary gap"):
                verify.verify_progress(root, census, None)
            (root / "docs/PROGRESS.md").write_text("| [RE-007-x](x) | other |\n", encoding="utf-8")
            verify.verify_progress(root, census, None)
            # A row of another function may name the FDE as its caller; a row over any part of it may not.
            for extent, held in (("0x3ec1350..0x3ec1599", True), ("0x4472001..0x4472010", True),
                                 ("0x446c200..0x4472001", False), ("0x4472000..0x4472010", False)):
                (root / "docs/PROGRESS.md").write_text(
                    f"| [callee of 0x446c200](../RE-007-x) | `{extent}` | rebuild | 1/2 |\n", encoding="utf-8")
                if held:
                    verify.verify_progress(root, census, None)
                    continue
                with self.assertRaisesRegex(verify.VerificationError, "re007_rows_0x446c200; the boundary gap"):
                    verify.verify_progress(root, census, None)

    def test_live_inventory_must_still_map_the_fde(self) -> None:
        live = (REPO_ROOT / verify.INVENTORY / "inventory.tsv").read_text(encoding="utf-8")
        row = next(line for line in live.splitlines() if line.startswith("0x446c200\t"))
        with tempfile.TemporaryDirectory() as tmp:
            table = Path(tmp) / verify.INVENTORY / "inventory.tsv"
            table.parent.mkdir(parents=True)
            # Other rows may change with a refresh; this one may not.
            table.write_text(live.replace("0x17db620", "0x17db621"), encoding="utf-8")
            verify.verify_inventory(Path(tmp))
            for old, new in (("0x4472001", "0x4472000"), ("confirmed-location", "lead"),
                             ("clearinghouse/clearinghouse.rs", "clearinghouse/user_state.rs"), (row, "")):
                self.assertIn(old, row)
                table.write_text(live.replace(row, row.replace(old, new)), encoding="utf-8")
                with self.assertRaisesRegex(verify.VerificationError, "no longer maps 0x446c200"):
                    verify.verify_inventory(Path(tmp))

    def test_registered_window_inside_the_fde_rejected(self) -> None:
        self.assertEqual((verify.ADL_START, verify.ADL_END), (0x446C200, 0x4472001))
        outside = [{"id": "a", "start": 0x446C1F0, "end": 0x446C200}, {"id": "b", "start": 0x4472001, "end": 0x4472010}]
        verify.verify_no_overlap(outside, PACKET)
        for start, end in ((0x446C200, 0x4472001), (0x446D000, 0x446D010), (0x4472000, 0x4472010)):
            with self.assertRaisesRegex(verify.VerificationError, "overlap detected"):
                verify.verify_no_overlap(outside + [{"id": "c", "start": start, "end": end}], PACKET)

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
        # Every snapshot entry must name the census commit.
        verify.snapshot_blob = lambda *args: None
        try:
            for path in verify.SNAPSHOT_EVIDENCE_PATHS:
                item, = (item for item in census["evidence_files"] if item["path"] == path)
                commit, item["snapshot_commit"] = item["snapshot_commit"], "0" * 40
                with self.assertRaisesRegex(verify.VerificationError, "must name the census commit"):
                    verify.verify_repo_evidence(REPO_ROOT, census)
                item["snapshot_commit"] = commit
        finally:
            verify.snapshot_blob = original


if __name__ == "__main__":
    unittest.main()
