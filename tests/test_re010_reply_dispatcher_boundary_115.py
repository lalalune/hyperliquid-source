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
sys.path.insert(0, str(REPO_ROOT / "tests"))
import pinned_tree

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


def registry_overlaps(repo_root: Path) -> tuple[int, list]:
    """Count registered windows and list those overlapping the dispatcher FDE."""
    count, overlaps = 0, []
    shards = sorted((repo_root / "research/byte-windows").glob("*.json"))
    for path in [repo_root / "research/byte-windows.json", *shards]:
        data = json.loads(path.read_text(encoding="utf-8"))
        for window in data["windows"] if isinstance(data, dict) else data:
            count += 1
            if window["start"] < verify.FDE_END and verify.FDE_START < window["end"]:
                overlaps.append((path.name, window["start"], window["end"]))
    return count, overlaps


class Re010ReplyDispatcherPacketTest(unittest.TestCase):
    def copy_packet(self, tmp: str) -> Path:
        destination = Path(tmp) / "packet"
        shutil.copytree(PACKET, destination)
        return destination

    def test_packet_verifies_live_evidence_and_census_snapshots(self) -> None:
        # Only the three snapshot pins use history. The verifier needs the live
        # checkout for the other 11 files, today's registry and the target ELF.
        census = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        has_snapshot = pinned_tree.commit_available(census["generated_from_commit"])
        result = verify.verify_packet(PACKET, REPO_ROOT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["manifest_entries"], 7)
        self.assertEqual(result["fixtures"], 12)
        self.assertEqual(result["not_run"], 12)
        self.assertFalse(result["execution_authorized"])
        self.assertEqual(result["evidence_files_checked"], 11)
        self.assertEqual(result["snapshot_evidence_files"], 3)
        self.assertEqual(result["snapshot_evidence_verified"], 3 if has_snapshot else 0)
        self.assertEqual(result["byte_window_files_checked"],
                         1 + len(list((REPO_ROOT / "research/byte-windows").glob("*.json"))))
        # An LFS pointer where LFS was not fetched; the authenticated target ELF where it was (CI).
        self.assertIn(result["artifact_kind"], ("git_lfs_pointer", "elf"))
        self.assertEqual(result["artifact_available"], result["artifact_kind"] == "elf")
        if result["artifact_available"]:
            self.assertEqual(len(result["target_bytes"]["call_sites"]), 12)

    def test_snapshots_are_pinned_to_the_census_commit(self) -> None:
        census = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        original = verify.snapshot_blob
        try:
            # Shallow clone: no history, so the snapshot digests are reported as not verified.
            verify.snapshot_blob = lambda *args: None
            self.assertEqual(verify.verify_repo_evidence(REPO_ROOT, census)["snapshot_evidence_verified"], 0)
            verify.snapshot_blob = lambda *args: b"other bytes\n"
            with self.assertRaisesRegex(verify.VerificationError, "snapshot evidence hash mismatch"):
                verify.verify_repo_evidence(REPO_ROOT, census)
        finally:
            verify.snapshot_blob = original
        census["evidence_files"][1]["snapshot_commit"] = "0" * 40
        with self.assertRaisesRegex(verify.VerificationError, "must name the census commit"):
            verify.verify_repo_evidence(REPO_ROOT, census)

    def test_window_snapshot_counts_are_recomputed(self) -> None:
        census = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        registered = census["registered_window_census"]
        other = {"start": 0x1000, "end": 0x1010}
        index = json.dumps({"windows": [other] * registered["main_windows"]}).encode()
        shards = [[] for _ in range(registered["shard_files"] - 1)] + [[other] * registered["shard_windows"]]
        verify.verify_window_snapshot(census, index, shards)
        shards[-1][0] = {"start": 0x36AEC00, "end": 0x36AEC10}
        with self.assertRaisesRegex(verify.VerificationError, "registry_overlaps_for_36aec00: 0 != 1"):
            verify.verify_window_snapshot(census, index, shards)
        with self.assertRaisesRegex(verify.VerificationError, "mismatch for shard_files"):
            verify.verify_window_snapshot(census, index, shards[1:])

    def test_live_window_must_keep_the_recorded_extent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard = root / "research/byte-windows/exchange.json"
            shard.parent.mkdir(parents=True)
            (root / "research/byte-windows.json").write_text('{"windows": []}', encoding="utf-8")
            for start, end in ((0x36AEC00, 0x36AEF60), (0x36AEF00, 0x36AF000)):
                shard.write_text(json.dumps({"windows": [{"id": "x", "start": start, "end": end}]}), encoding="utf-8")
                with self.assertRaisesRegex(verify.VerificationError, "contradicts the FDE"):
                    verify.verify_live_windows(root)
            shard.write_text(json.dumps({"windows": [{"id": "x", "start": 0x36AEC00, "end": 0x36AEF61}]}),
                             encoding="utf-8")
            self.assertEqual(verify.verify_live_windows(root), (2, 1))

    def test_target_byte_corruptions_rejected(self) -> None:
        target = REPO_ROOT / verify.TARGET_REL
        if verify.inspect_artifact(target)["kind"] != "elf":
            self.skipTest("the target is an LFS pointer in this checkout")
        data = bytearray(target.read_bytes())
        derived = verify.verify_target_bytes(data)
        self.assertEqual(derived["fde_extent"], [0x36AEC00, 0x36AEF61])
        self.assertEqual(sorted(set(derived["call_sites"].values())), [
            0x27048A0, 0x2705280, 0x2C70FE0, 0x2C71250, 0x5601970, 0x5601BE0,
            0x5601E50, 0x5605EE0, 0x5863AB0, 0x5865D80, 0x5866CB0, 0x5867480])
        for offset, message in ((verify.FDE_FILE_OFFSET + 0x100, "body bytes changed"),
                                (verify.JUMP_TABLE + 4 * 14, "table word 14"),
                                (verify.NEXT_TABLE_LEA - 0x1000 + 3, "next function's table"),
                                (verify.NEXT_TABLE, "last byte of the call"),
                                (verify.CALL_SLOT_RELA_OFFSET + 16, "slot 0x64e6420"),
                                (0x2704C7E - 0x1000 + 2, "11 call sites")):
            data[offset] ^= 1
            with self.subTest(offset=hex(offset)), self.assertRaisesRegex(verify.VerificationError, message):
                verify.verify_target_bytes(data)
            data[offset] ^= 1

<<<<<<< HEAD
    def test_current_tree_has_no_window_of_another_extent(self) -> None:
        windows, overlaps = registry_overlaps(REPO_ROOT)
        self.assertGreater(windows, 0)
        # Unregistered at the census commit; a later match may cover exactly the recorded extent.
=======
    def test_current_tree_has_at_most_the_exact_dispatcher_window_and_its_progress_row(self) -> None:
        windows, overlaps = registry_overlaps(REPO_ROOT)
        self.assertGreater(windows, 0)
        # RE-005-node115-action-reply-answer matched the function after the census; the README allows only its exact extent.
>>>>>>> origin/main
        self.assertLessEqual(len(overlaps), 1)
        for _, start, end in overlaps:
            self.assertEqual((start, end), (verify.FDE_START, verify.FDE_END))
        progress = (REPO_ROOT / "docs/PROGRESS.md").read_text(encoding="utf-8").splitlines()
        rows = [line for line in progress if line.startswith("|")]
        self.assertTrue(any("RE-010" in line for line in rows))
<<<<<<< HEAD
        # The registry and the generated table agree on whether the function is matched.
        listed = [line for line in rows if "`0x36aec00..0x36aef61`" in line]
        self.assertEqual(len(listed), len(overlaps))
        self.assertEqual([line for line in rows if "36aec00" in line.lower()], listed)
=======
        named = [line for line in rows if "36aec00" in line.lower()]
        self.assertLessEqual(len(named), len(overlaps))
        for line in named:
            self.assertIn("`0x36aec00..0x36aef61`", line)
>>>>>>> origin/main

    def test_registry_overlap_control(self) -> None:
        start, end = verify.FDE_START, verify.FDE_END
        with tempfile.TemporaryDirectory() as tmp:
            shards = Path(tmp) / "research/byte-windows"
            shards.mkdir(parents=True)
            main = [{"start": start - 16, "end": start}, {"start": start - 16, "end": start + 1}]
            shard = [{"start": end, "end": end + 16}, {"start": end - 1, "end": end + 16}]
            (shards.parent / "byte-windows.json").write_text(json.dumps({"windows": main}), encoding="utf-8")
            (shards / "shard.json").write_text(json.dumps({"windows": shard}), encoding="utf-8")
            self.assertEqual(registry_overlaps(Path(tmp)), (4, [
                ("byte-windows.json", start - 16, start + 1), ("shard.json", end - 1, end + 16)]))

    def test_current_tree_evidence_rows_reconcile(self) -> None:
        verify.verify_evidence_rows(REPO_ROOT)

    def test_current_artifact_is_the_pinned_target(self) -> None:
        artifact = REPO_ROOT / verify.TARGET_REL
        observed = verify.inspect_artifact(artifact)
        self.assertIn(observed["kind"], ("elf", "git_lfs_pointer"))
        if observed["kind"] == "elf":
            with artifact.open("rb") as handle:
                handle.seek(verify.FDE_FILE_OFFSET)
                body = handle.read(verify.FDE_SIZE)
            self.assertEqual(hashlib.sha256(body).hexdigest(), verify.FDE_BODY_SHA256)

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
