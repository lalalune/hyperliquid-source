#!/usr/bin/env python3
"""Offline checks for the RE-003 node #115 frozen synthetic fixture packet."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock


REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-003-node115-offline-differential-fixtures"
MANIFEST_PATH = PACKET_DIR / "manifest.json"
HARNESS_DIR = REPO_ROOT / "research" / "work-items" / "RE-003-node115-offline-differential-harness"
RECORDS_PATH = HARNESS_DIR / "records.json"
HARNESS_PATH = HARNESS_DIR / "harness.py"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VISOR_SHA256 = "89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31"
OLD_WRONG_VISOR_SHA256 = "b779b44db04f1b241932325f5a57bc4282b8869bc87d526b172186e54b144f4d"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_harness():
    name = "re003_offline_harness_for_fixture_tests"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HARNESS_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


BINARY_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"MZ",
    b"\x1f\x8b",
    b"PK\x03\x04",
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
)


def verify_sha256_manifest(manifest_path: pathlib.Path) -> None:
    """Verify every listed digest AND exact packet file-set equality.

    The packet directory (recursively, excluding MANIFEST.sha256 itself) must
    contain exactly the files named in MANIFEST.sha256. Any unlisted/extra file
    (or duplicate/traversal entry, symlink, or missing file) is rejected.
    """
    manifest_path = manifest_path.resolve()
    root = manifest_path.parent
    entries = [
        line
        for line in manifest_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not entries:
        raise AssertionError(f"empty manifest: {manifest_path}")
    listed: set[str] = set()
    for line in entries:
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise AssertionError(f"malformed manifest line: {line!r}")
        expected_digest, relname = parts
        cleaned = relname.strip().lstrip("*")
        rel = pathlib.PurePosixPath(cleaned)
        if not cleaned or rel.is_absolute() or ".." in rel.parts or "." in rel.parts:
            raise AssertionError(f"unsafe manifest path: {cleaned!r}")
        rel_posix = rel.as_posix()
        if rel_posix in listed:
            raise AssertionError(f"duplicate manifest entry: {rel_posix}")
        listed.add(rel_posix)
        target = root / pathlib.Path(*rel.parts)
        if target.is_symlink():
            raise AssertionError(f"symlink not allowed in packet: {rel_posix}")
        if not target.is_file():
            raise AssertionError(f"manifest entry missing file: {target}")
        actual_digest = sha256_bytes(target.read_bytes())
        if actual_digest != expected_digest:
            raise AssertionError(
                f"digest mismatch for {target}: {actual_digest} != {expected_digest}"
            )

    actual_files: set[str] = set()
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise AssertionError(
                f"symlink not allowed in packet: {path.relative_to(root).as_posix()}"
            )
        if path.is_file():
            rel_posix = path.relative_to(root).as_posix()
            if rel_posix != manifest_path.name:
                actual_files.add(rel_posix)
    unlisted = sorted(actual_files - listed)
    if unlisted:
        raise AssertionError(f"unlisted file(s) in packet not in manifest: {unlisted}")
    missing = sorted(listed - actual_files)
    if missing:
        raise AssertionError(f"manifest entry missing from packet: {missing}")


def scan_packet_files_text_only(packet_dir: pathlib.Path) -> list[str]:
    """Recursively scan EVERY packet file, including any unlisted file."""
    packet_dir = packet_dir.resolve()
    scanned: list[str] = []
    for path in sorted(packet_dir.rglob("*")):
        rel = path.relative_to(packet_dir).as_posix()
        if path.is_symlink():
            raise AssertionError(f"symlink not allowed in packet: {rel}")
        if not path.is_file():
            continue
        raw = path.read_bytes()
        scanned.append(rel)
        for magic in BINARY_MAGICS:
            if raw.startswith(magic):
                raise AssertionError(f"binary magic {magic!r} in packet file: {rel}")
        if b"\x7fELF" in raw or b"\x00" in raw:
            raise AssertionError(f"ELF or NUL binary content in packet file: {rel}")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AssertionError(f"non-UTF-8 binary content in packet file: {rel}: {exc}")
        for idx, ch in enumerate(text):
            if (ord(ch) < 32 and ch not in "\t\n\r") or ord(ch) == 127:
                raise AssertionError(
                    f"binary control character U+{ord(ch):04X} at offset {idx} in packet file: {rel}"
                )
    return scanned


class FixturePacketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_json(MANIFEST_PATH)
        cls.records = load_json(RECORDS_PATH)
        cls.harness = load_harness()

    def test_manifest_identity_fields_and_frozen_bytes(self) -> None:
        manifest = self.manifest
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["packet_id"], "RE-003-node115-offline-differential-fixtures")
        self.assertEqual(manifest["target"]["sha256"], NODE115_SHA256)
        self.assertEqual(manifest["target"]["architecture"], "x86_64")
        self.assertEqual(manifest["target_execution_status"], "not-run")
        self.assertEqual(manifest["captured_artifact_approval_status"], "not-run")
        self.assertEqual(manifest["license"], "MIT")
        self.assertEqual(manifest["fixture_format_version"], "re003-synthetic-json-v1")
        self.assertTrue(manifest["sanitization_summary"].strip())

        fixtures = manifest["fixtures"]
        self.assertGreaterEqual(len(fixtures), 1)
        ids = set()
        for fixture in fixtures:
            with self.subTest(fixture=fixture.get("id")):
                for key in (
                    "id",
                    "path",
                    "provenance",
                    "license",
                    "format_version",
                    "byte_length",
                    "sha256",
                    "intended_boundary",
                    "expected_result",
                    "sanitization_record",
                ):
                    self.assertIn(key, fixture)
                self.assertNotIn(fixture["id"], ids)
                ids.add(fixture["id"])
                self.assertEqual(fixture["license"], "MIT")
                self.assertEqual(fixture["format_version"], manifest["fixture_format_version"])
                self.assertTrue(fixture["provenance"].strip())
                self.assertTrue(fixture["intended_boundary"].strip())

                rel = pathlib.PurePosixPath(fixture["path"])
                self.assertFalse(rel.is_absolute())
                self.assertNotIn("..", rel.parts)
                fixture_path = PACKET_DIR / pathlib.Path(*rel.parts)
                raw = fixture_path.read_bytes()
                self.assertEqual(len(raw), fixture["byte_length"])
                self.assertEqual(sha256_bytes(raw), fixture["sha256"])
                self.assertLessEqual(len(raw), self.harness.DEFAULT_MAX_FIXTURE_BYTES)
                text = raw.decode("utf-8")
                parsed = json.loads(text)
                self.assertIsInstance(parsed, dict)
                self.assertFalse(raw.startswith(b"\x7fELF"))
                self.assertNotIn(b"\x00", raw)

                expected = fixture["expected_result"]
                self.assertEqual(expected["exit_code"], 0)
                self.assertTrue(expected["independently_justified"].strip())
                stdout = expected["stdout_utf8"].encode("utf-8")
                self.assertEqual(sha256_bytes(stdout), expected["stdout_sha256"])

                sanitization = fixture["sanitization_record"]
                self.assertTrue(sanitization["synthetic_only"])
                self.assertFalse(sanitization["contains_live_data"])
                self.assertFalse(sanitization["contains_keys_or_credentials"])
                self.assertFalse(sanitization["contains_pii"])
                self.assertFalse(sanitization["contains_executable_bytes"])
                self.assertTrue(sanitization["reviewed_text_utf8"])
                self.assertTrue(sanitization["notes"].strip())

    def test_expected_results_are_independently_justified(self) -> None:
        expected_outputs = {
            "re003-fx-001-int-sum": "42\n",
            "re003-fx-002-int-boundary": "2147483648\n",
        }
        for fixture in self.manifest["fixtures"]:
            with self.subTest(fixture=fixture["id"]):
                input_obj = json.loads(
                    (PACKET_DIR / fixture["path"]).read_text(encoding="utf-8")
                )
                independently_computed = str(input_obj["a"] + input_obj["b"]) + "\n"
                self.assertEqual(independently_computed, fixture["expected_result"]["stdout_utf8"])
                self.assertEqual(independently_computed, expected_outputs[fixture["id"]])

    def test_records_json_binds_exact_manifest_and_fixture_hashes(self) -> None:
        records = self.records
        self.assertEqual(records["target_sha256"], NODE115_SHA256)
        self.assertEqual(records["target_execution_status"], "not-run")
        self.assertEqual(records["captured_artifact_approval_status"], "not-run")

        packet = records["fixture_packet"]
        self.assertEqual(packet["target_sha256"], NODE115_SHA256)
        self.assertEqual(packet["packet_id"], self.manifest["packet_id"])
        self.assertEqual(packet["fixture_format_version"], self.manifest["fixture_format_version"])
        self.assertEqual(packet["target_execution_status"], "not-run")
        self.assertEqual(packet["captured_artifact_approval_status"], "not-run")
        self.assertEqual(packet["manifest_sha256"], sha256_bytes(MANIFEST_PATH.read_bytes()))
        self.assertTrue((REPO_ROOT / packet["manifest_path"]).is_file())

        manifest_fixtures = {
            f["id"]: {
                "id": f["id"],
                "path": f["path"],
                "format_version": f["format_version"],
                "byte_length": f["byte_length"],
                "sha256": f["sha256"],
            }
            for f in self.manifest["fixtures"]
        }
        record_fixtures = {f["id"]: f for f in packet["fixtures"]}
        self.assertEqual(record_fixtures, manifest_fixtures)
        for fixture in packet["fixtures"]:
            raw = (PACKET_DIR / fixture["path"]).read_bytes()
            self.assertEqual(fixture["byte_length"], len(raw))
            self.assertEqual(fixture["sha256"], sha256_bytes(raw))

        controls = {c["control"]: c for c in records["fixture_identity_controls"]}
        self.assertTrue(all(c["passed"] for c in controls.values()))
        mutation = controls["F3_one_byte_fixture_mutation_rejected_before_launch"]
        self.assertEqual(mutation["actual"], "rejected")
        self.assertEqual(mutation["reason"], "fixture_sha256_mismatch")
        self.assertEqual(mutation["processes_launched"], 0)
        captured = controls["F4_captured_artifact_approval_stays_not_run"]
        self.assertEqual(captured["actual"], "not-run")
        self.assertEqual(captured["processes_launched"], 0)

        f1 = controls["F1_fixture_manifest_hashes_match_frozen_bytes"]
        self.assertEqual(f1["expected"], "match")
        self.assertEqual(f1["actual"], "match")
        self.assertTrue(f1["passed"])
        f2 = controls["F2_records_json_binds_exact_fixture_hashes"]
        self.assertEqual(f2["expected"], "match")
        self.assertEqual(f2["actual"], "match")
        self.assertTrue(f2["passed"])
        f5 = controls["F5_missing_fixture_rejected_before_launch"]
        self.assertEqual(f5["expected"], "rejected")
        self.assertEqual(f5["actual"], "rejected")
        self.assertEqual(f5["reason"], "missing_fixture_file")
        self.assertEqual(f5["processes_launched"], 0)
        self.assertTrue(f5["passed"])
        f6 = controls["F6_forbidden_env_and_mask_controls_rejected_before_launch"]
        self.assertEqual(f6["expected"], "rejected")
        self.assertEqual(f6["actual"], "rejected")
        self.assertEqual(
            f6["reasons"],
            [
                "forbidden_env_var:GITHUB_TOKEN",
                "unapproved_normalization_mask:unreviewed_mask",
                "altered_normalization_mask:reviewed_mask",
            ],
        )
        self.assertEqual(f6["processes_launched"], 0)
        self.assertTrue(f6["passed"])

        for name in (
            "F9_forbidden_env_deny_by_default_allowlist_bare_names_rejected",
            "F10_oversized_fixture_rejected_before_full_read",
            "F11_unlisted_extra_file_rejected_by_manifest_file_set",
            "F12_unlisted_binary_scanned_rejected_even_unlisted",
        ):
            with self.subTest(control=name):
                self.assertIn(name, controls)
                self.assertEqual(controls[name]["expected"], "rejected")
                self.assertEqual(controls[name]["actual"], "rejected")
                self.assertTrue(controls[name]["passed"])
                self.assertEqual(controls[name]["processes_launched"], 0)

        f9 = controls["F9_forbidden_env_deny_by_default_allowlist_bare_names_rejected"]
        self.assertEqual(f9["reviewed_allowlist"], ["LC_ALL", "TZ", "PATH"])
        self.assertEqual(f9["rejected_bare_keys"], ["TOKEN", "SECRET", "PASSWORD", "PROXY"])
        self.assertEqual(
            f9["reasons"],
            [
                "forbidden_env_var:TOKEN",
                "forbidden_env_var:SECRET",
                "forbidden_env_var:PASSWORD",
                "forbidden_env_var:PROXY",
                "forbidden_env_var:token",
                "forbidden_env_var:Secret",
            ],
        )
        f10 = controls["F10_oversized_fixture_rejected_before_full_read"]
        self.assertEqual(f10["reasons"], ["oversized_fixture"])
        self.assertEqual(f10["fixture_actual_bytes"], 4096)
        self.assertEqual(f10["max_fixture_bytes"], 32)
        self.assertEqual(f10["bounded_read_max_allowed_bytes"], 33)
        self.assertEqual(f10["bounded_read_requested_bytes"], 33)
        self.assertFalse(f10["stat_size_rejection_opened_fixture"])
        f11 = controls["F11_unlisted_extra_file_rejected_by_manifest_file_set"]
        self.assertEqual(f11["reason"], "unlisted_file_in_packet")
        self.assertTrue(f11["unlisted_binary_file_rejected"])
        self.assertTrue(f11["unlisted_text_file_rejected"])
        f12 = controls["F12_unlisted_binary_scanned_rejected_even_unlisted"]
        self.assertEqual(f12["reason"], "binary_content_in_packet_file")
        self.assertEqual(f12["scanned_packet_files_count"], 6)
        self.assertTrue(f12["unlisted_elf_rejected"])
        self.assertTrue(f12["unlisted_macho_rejected"])
        self.assertTrue(f12["unlisted_nul_binary_rejected"])

        harness_controls = {c["control"]: c for c in records["controls"]}
        self.assertEqual(
            harness_controls["C10_captured_node115_approval_gate"]["actual"], "not-run"
        )

    def test_one_byte_fixture_mutation_rejected_before_process_launch(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        original = (PACKET_DIR / fixture_entry["path"]).read_bytes()
        if b"40" in original:
            mutated_bytes = original.replace(b"40", b"41", 1)
        else:
            mutated_bytes = original[:-1] + bytes([original[-1] ^ 0x01])
        self.assertEqual(len(mutated_bytes), len(original))
        self.assertEqual(
            sum(a != b for a, b in zip(original, mutated_bytes)),
            1,
        )
        self.assertNotEqual(sha256_bytes(mutated_bytes), fixture_entry["sha256"])

        with tempfile.TemporaryDirectory(prefix="re003-fixture-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub = tmp / "bwrap-placeholder"
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            mutated_fixture = tmp / "mutated.json"
            mutated_fixture.write_bytes(mutated_bytes)
            missing_fixture = tmp / "missing.json"

            target_sha = sha256_bytes(target.read_bytes())
            independent_sha = sha256_bytes(independent.read_bytes())

            def make_spec(fixture_path: pathlib.Path, case_id: str):
                return self.harness.CaseSpec(
                    case_id=case_id,
                    bounded_question="RE-003 fixture identity negative control",
                    target_path=target,
                    expected_target_sha256=target_sha,
                    independent_path=independent,
                    expected_independent_sha256=independent_sha,
                    fixture_path=fixture_path,
                    expected_fixture_sha256=fixture_entry["sha256"],
                    fixture_format="json",
                )

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"):
                good_spec = make_spec(PACKET_DIR / fixture_entry["path"], "fixture_good")
                status, reason, meta = self.harness.admit_case(
                    good_spec, bwrap_path=str(bwrap_stub)
                )
                self.assertEqual((status, reason), ("admitted", "ok"))
                self.assertEqual(meta["fixture_sha256"], fixture_entry["sha256"])
                self.assertEqual(meta["fixture_len"], fixture_entry["byte_length"])

                with mock.patch.object(
                    self.harness,
                    "run_isolated",
                    side_effect=AssertionError("process must not launch"),
                ):
                    mutated_record = self.harness.execute_case(
                        make_spec(mutated_fixture, "fixture_one_byte_mutated"),
                        bwrap_path=str(bwrap_stub),
                    )
                    missing_record = self.harness.execute_case(
                        make_spec(missing_fixture, "fixture_missing"),
                        bwrap_path=str(bwrap_stub),
                    )

            self.assertEqual(mutated_record["outcome"], "rejected")
            self.assertEqual(
                mutated_record["admission"]["reason"], "fixture_sha256_mismatch"
            )
            self.assertEqual(mutated_record["runs"], {})
            self.assertEqual(mutated_record["metadata"]["fixture_sha256"], sha256_bytes(mutated_bytes))
            self.assertEqual(missing_record["outcome"], "rejected")
            self.assertEqual(missing_record["admission"]["reason"], "missing_fixture_file")
            self.assertEqual(missing_record["runs"], {})

    def test_missing_fixture_rejected_before_process_launch(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-missing-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")

            spec = self.harness.CaseSpec(
                case_id="fixture_missing",
                bounded_question="RE-003 fixture identity missing control",
                target_path=target,
                expected_target_sha256=sha256_bytes(target.read_bytes()),
                independent_path=independent,
                expected_independent_sha256=sha256_bytes(independent.read_bytes()),
                fixture_path=tmp / "missing.json",
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
            )

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                record = self.harness.execute_case(spec, bwrap_path=str(bwrap_stub))

            self.assertEqual(record["outcome"], "rejected")
            self.assertEqual(record["admission"]["reason"], "missing_fixture_file")
            self.assertEqual(record["runs"], {})

    def test_empty_and_malformed_fixture_rejected_before_process_launch(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-empty-malformed-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            empty_fixture = tmp / "empty.json"
            empty_fixture.write_bytes(b"")
            malformed_fixture = tmp / "malformed.json"
            malformed_fixture.write_bytes(b"{not-json")
            base = dict(
                bounded_question="RE-003 empty and malformed fixture controls",
                target_path=target,
                expected_target_sha256=sha256_bytes(target.read_bytes()),
                independent_path=independent,
                expected_independent_sha256=sha256_bytes(independent.read_bytes()),
                fixture_format="json",
            )
            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                empty_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="empty_fixture",
                        fixture_path=empty_fixture,
                        expected_fixture_sha256=sha256_bytes(b""),
                        **base,
                    ),
                    bwrap_path=str(bwrap_stub),
                )
                malformed_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="malformed_fixture",
                        fixture_path=malformed_fixture,
                        expected_fixture_sha256=sha256_bytes(b"{not-json"),
                        **base,
                    ),
                    bwrap_path=str(bwrap_stub),
                )

            self.assertEqual(empty_record["outcome"], "rejected")
            self.assertEqual(empty_record["admission"]["reason"], "empty_fixture")
            self.assertEqual(empty_record["runs"], {})
            self.assertEqual(empty_record["metadata"]["fixture_len"], 0)
            self.assertEqual(malformed_record["outcome"], "rejected")
            self.assertEqual(malformed_record["admission"]["reason"], "malformed_json_fixture")
            self.assertEqual(malformed_record["runs"], {})
            self.assertEqual(malformed_record["metadata"]["fixture_len"], len(b"{not-json"))

    def test_forbidden_env_and_mask_controls_rejected_before_process_launch(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-env-mask-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            target_sha = sha256_bytes(target.read_bytes())
            independent_sha = sha256_bytes(independent.read_bytes())

            base_kwargs = dict(
                bounded_question="RE-003 forbidden env and mask controls",
                target_path=target,
                expected_target_sha256=target_sha,
                independent_path=independent,
                expected_independent_sha256=independent_sha,
                fixture_path=PACKET_DIR / fixture_entry["path"],
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
            )
            reviewed = self.harness.NormalizationMask(
                mask_id="reviewed_mask",
                start=0,
                end=1,
                reason="reviewed test mask",
                source_evidence="unit-test-only",
            )
            altered = self.harness.NormalizationMask(
                mask_id="reviewed_mask",
                start=0,
                end=2,
                reason="altered reviewed test mask",
                source_evidence="unit-test-only",
            )
            unreviewed = self.harness.NormalizationMask(
                mask_id="unreviewed_mask",
                start=0,
                end=1,
                reason="unreviewed test mask",
                source_evidence="none",
            )

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                env_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="forbidden_env",
                        env_allowlist=(("LC_ALL", "C"), ("GITHUB_TOKEN", "redacted")),
                        **base_kwargs,
                    ),
                    bwrap_path=str(bwrap_stub),
                )
                unapproved_mask_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="unapproved_mask",
                        normalization_masks=(unreviewed,),
                        **base_kwargs,
                    ),
                    reviewed_mask_allowlist={},
                    bwrap_path=str(bwrap_stub),
                )
                altered_mask_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="altered_mask",
                        normalization_masks=(altered,),
                        **base_kwargs,
                    ),
                    reviewed_mask_allowlist={"reviewed_mask": reviewed},
                    bwrap_path=str(bwrap_stub),
                )

            self.assertEqual(env_record["outcome"], "rejected")
            self.assertEqual(env_record["admission"]["reason"], "forbidden_env_var:GITHUB_TOKEN")
            self.assertEqual(env_record["runs"], {})
            self.assertEqual(unapproved_mask_record["outcome"], "rejected")
            self.assertEqual(
                unapproved_mask_record["admission"]["reason"],
                "unapproved_normalization_mask:unreviewed_mask",
            )
            self.assertEqual(unapproved_mask_record["runs"], {})
            self.assertEqual(altered_mask_record["outcome"], "rejected")
            self.assertEqual(
                altered_mask_record["admission"]["reason"],
                "altered_normalization_mask:reviewed_mask",
            )
            self.assertEqual(altered_mask_record["runs"], {})

    def test_captured_artifact_approval_gate_stays_not_run(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-approval-test-") as td:
            tmp = pathlib.Path(td)
            captured = tmp / "copied-captured-stub.bin"
            independent = tmp / "independent_stub.txt"
            captured.write_bytes(b"synthetic stand-in for captured identity test\n")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub = tmp / "bwrap-placeholder"
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")

            captured_sha = sha256_bytes(captured.read_bytes())
            independent_sha = sha256_bytes(independent.read_bytes())
            spec = self.harness.CaseSpec(
                case_id="captured_approval_stays_not_run",
                bounded_question="RE-003 captured artifact approval gate",
                target_path=captured,
                expected_target_sha256=captured_sha,
                independent_path=independent,
                expected_independent_sha256=independent_sha,
                fixture_path=PACKET_DIR / fixture_entry["path"],
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
                target_is_python_script=False,
            )

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(
                        self.harness,
                        "CAPTURED_ARTIFACT_HASHES",
                        frozenset({captured_sha}),
                    ), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                record = self.harness.execute_case(spec, bwrap_path=str(bwrap_stub))

            self.assertEqual(record["outcome"], "not-run")
            self.assertEqual(
                record["admission"]["reason"],
                "captured_artifact_requires_separate_execution_approval",
            )
            self.assertEqual(record["runs"], {})

    def test_captured_artifact_gate_bound_to_node115_digest_and_path(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        self.assertIn(NODE115_SHA256, self.harness.CAPTURED_ARTIFACT_HASHES)
        with tempfile.TemporaryDirectory(prefix="re003-node115-gate-test-") as td:
            tmp = pathlib.Path(td)
            artifacts_dir = tmp / "artifacts"
            captured_path = artifacts_dir / "node" / "115" / "hl-node"
            captured_path.parent.mkdir(parents=True)
            captured_path.write_bytes(b"synthetic stand-in; not the node #115 binary\n")
            independent = tmp / "independent_stub.txt"
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub = tmp / "bwrap-placeholder"
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")

            spec = self.harness.CaseSpec(
                case_id="node115_captured_approval_stays_not_run",
                bounded_question="RE-003 captured node #115 approval gate",
                target_path=captured_path,
                expected_target_sha256=NODE115_SHA256,
                independent_path=independent,
                expected_independent_sha256=sha256_bytes(independent.read_bytes()),
                fixture_path=PACKET_DIR / fixture_entry["path"],
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
                target_is_python_script=False,
            )

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(self.harness, "ARTIFACTS_DIR", artifacts_dir.resolve()), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                record = self.harness.execute_case(spec, bwrap_path=str(bwrap_stub))

            self.assertEqual(record["outcome"], "not-run")
            self.assertEqual(
                record["admission"]["reason"],
                "captured_artifact_requires_separate_execution_approval",
            )
            self.assertEqual(record["runs"], {})
            self.assertEqual(record["metadata"]["target_sha256"], sha256_bytes(captured_path.read_bytes()))

            # Digest branch: actual node #115 digest on a path OUTSIDE artifacts/.
            copied_node = tmp / "copied-hl-node.bin"
            copied_node.write_bytes(b"synthetic copied node stand-in outside artifacts\n")
            digest_spec = dataclasses.replace(
                spec,
                case_id="node115_digest_outside_artifacts",
                target_path=copied_node,
            )
            real_sha256_file = self.harness.sha256_file

            def fake_sha256_file(path: pathlib.Path) -> str:
                if pathlib.Path(path) == copied_node:
                    return NODE115_SHA256
                return real_sha256_file(path)

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(self.harness, "sha256_file", side_effect=fake_sha256_file), \
                    mock.patch.object(
                        self.harness, "ARTIFACTS_DIR", (tmp / "no-artifacts").resolve()
                    ), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                digest_record = self.harness.execute_case(
                    digest_spec, bwrap_path=str(bwrap_stub)
                )

            self.assertEqual(digest_record["outcome"], "not-run")
            self.assertEqual(
                digest_record["admission"]["reason"],
                "captured_artifact_requires_separate_execution_approval",
            )
            self.assertEqual(digest_record["runs"], {})
            self.assertEqual(digest_record["metadata"]["target_sha256"], NODE115_SHA256)

    def test_visor_provenance_digest_is_bound(self) -> None:
        self.assertEqual(self.harness.VISOR_SHA256, VISOR_SHA256)
        self.assertIn(VISOR_SHA256, self.harness.CAPTURED_ARTIFACT_HASHES)
        self.assertNotEqual(self.harness.VISOR_SHA256, OLD_WRONG_VISOR_SHA256)
        self.assertNotIn(OLD_WRONG_VISOR_SHA256, self.harness.CAPTURED_ARTIFACT_HASHES)
        self.assertTrue(self.harness._is_captured_artifact(pathlib.Path("/tmp/any-copy.bin"), VISOR_SHA256))

    def test_copied_visor_digest_outside_artifacts_refused_without_approval(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-visor-gate-test-") as td:
            tmp = pathlib.Path(td)
            copied = tmp / "copied-hl-visor.bin"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            copied.write_bytes(b"synthetic stand-in for copied visor digest test\n")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            independent_sha = sha256_bytes(independent.read_bytes())

            spec = self.harness.CaseSpec(
                case_id="copied_visor_outside_artifacts",
                bounded_question="RE-003 copied visor approval gate",
                target_path=copied,
                expected_target_sha256=VISOR_SHA256,
                independent_path=independent,
                expected_independent_sha256=independent_sha,
                fixture_path=PACKET_DIR / fixture_entry["path"],
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
                target_is_python_script=False,
            )
            real_sha256_file = self.harness.sha256_file

            def fake_sha256_file(path: pathlib.Path) -> str:
                if pathlib.Path(path) == copied:
                    return VISOR_SHA256
                return real_sha256_file(path)

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(self.harness, "sha256_file", side_effect=fake_sha256_file), \
                    mock.patch.object(self.harness, "ARTIFACTS_DIR", (tmp / "no-artifacts").resolve()), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                record = self.harness.execute_case(spec, bwrap_path=str(bwrap_stub))

            self.assertEqual(record["outcome"], "not-run")
            self.assertEqual(
                record["admission"]["reason"],
                "captured_artifact_requires_separate_execution_approval",
            )
            self.assertEqual(record["runs"], {})
            self.assertEqual(record["metadata"]["target_sha256"], VISOR_SHA256)

    def test_independent_hash_and_fixture_change_rejected_before_launch(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-hash-change-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            target_sha = sha256_bytes(target.read_bytes())
            independent_sha = sha256_bytes(independent.read_bytes())
            fixture_path = PACKET_DIR / fixture_entry["path"]

            base = dict(
                bounded_question="RE-003 independent/fixture change controls",
                target_path=target,
                expected_target_sha256=target_sha,
                independent_path=independent,
                expected_independent_sha256=independent_sha,
                fixture_path=fixture_path,
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
            )
            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                target_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="target_hash_changed",
                        **{**base, "expected_target_sha256": "0" * 64},
                    ),
                    bwrap_path=str(bwrap_stub),
                )
                indep_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="independent_hash_changed",
                        **{**base, "expected_independent_sha256": "0" * 64},
                    ),
                    bwrap_path=str(bwrap_stub),
                )
                fixture_record = self.harness.execute_case(
                    self.harness.CaseSpec(
                        case_id="fixture_hash_changed",
                        **{**base, "expected_fixture_sha256": "0" * 64},
                    ),
                    bwrap_path=str(bwrap_stub),
                )

            self.assertEqual(target_record["outcome"], "rejected")
            self.assertEqual(target_record["admission"]["reason"], "target_sha256_mismatch")
            self.assertEqual(target_record["runs"], {})
            self.assertEqual(indep_record["outcome"], "rejected")
            self.assertEqual(indep_record["admission"]["reason"], "independent_sha256_mismatch")
            self.assertEqual(indep_record["runs"], {})
            self.assertEqual(fixture_record["outcome"], "rejected")
            self.assertEqual(fixture_record["admission"]["reason"], "fixture_sha256_mismatch")
            self.assertEqual(fixture_record["runs"], {})

    def test_memory_and_process_count_rlimits_declared_and_applied(self) -> None:
        spec = self.harness.CaseSpec(
            case_id="rlimit_probe",
            bounded_question="RE-003 rlimit coverage",
            target_path=pathlib.Path("/tmp/target"),
            expected_target_sha256="0" * 64,
            independent_path=pathlib.Path("/tmp/independent"),
            expected_independent_sha256="0" * 64,
            fixture_path=pathlib.Path("/tmp/fixture"),
            expected_fixture_sha256="0" * 64,
            memory_limit_bytes=268_435_456,
            process_limit=12,
        )
        limits = self.harness.expected_limits(spec)
        self.assertEqual(limits["memory_limit_bytes"], 268_435_456)
        self.assertEqual(limits["process_limit"], 12)
        self.assertEqual(limits["cpu_limit_seconds"], spec.cpu_limit_seconds)
        self.assertEqual(limits["fsize_limit_bytes"], spec.fsize_limit_bytes)
        self.assertEqual(limits["nofile_limit"], spec.nofile_limit)

        calls = []

        def fake_setrlimit(res, value):
            calls.append((res, value))

        with mock.patch.object(self.harness.resource, "setrlimit", side_effect=fake_setrlimit):
            self.harness.apply_process_limits(spec)

        by_resource = {res: value for res, value in calls}
        self.assertIn(self.harness.resource.RLIMIT_CPU, by_resource)
        self.assertIn(self.harness.resource.RLIMIT_FSIZE, by_resource)
        self.assertIn(self.harness.resource.RLIMIT_NOFILE, by_resource)
        if hasattr(self.harness.resource, "RLIMIT_AS"):
            self.assertEqual(
                by_resource[self.harness.resource.RLIMIT_AS],
                (268_435_456, 268_435_456),
            )
        if hasattr(self.harness.resource, "RLIMIT_NPROC"):
            self.assertEqual(
                by_resource[self.harness.resource.RLIMIT_NPROC],
                (12, 12),
            )

    def test_execution_approval_requires_command_args_scratch_limits(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-approval-complete-test-") as td:
            tmp = pathlib.Path(td)
            copied = tmp / "copied-hl-visor.bin"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            copied.write_bytes(b"synthetic stand-in for approval completeness test\n")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            independent_sha = sha256_bytes(independent.read_bytes())
            fixture_path = PACKET_DIR / fixture_entry["path"]

            spec = self.harness.CaseSpec(
                case_id="approval_completeness",
                bounded_question="RE-003 complete approval binding",
                target_path=copied,
                expected_target_sha256=VISOR_SHA256,
                independent_path=independent,
                expected_independent_sha256=independent_sha,
                fixture_path=fixture_path,
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
                target_is_python_script=False,
            )
            command, args = self.harness.expected_target_invocation(spec)
            limits = self.harness.expected_limits(spec)
            complete = self.harness.ExecutionApproval(
                approval_id="approval-001",
                bounded_question=spec.bounded_question,
                target_sha256=VISOR_SHA256,
                fixture_sha256=fixture_entry["sha256"],
                policy_id=self.harness.POLICY_ID,
                approved_by="reviewer",
                command=command,
                args=args,
                scratch_path="/scratch",
                limits=limits,
            )
            incomplete_variants = {
                "empty_command": dataclasses.replace(complete, command=""),
                "wrong_args": dataclasses.replace(complete, args=("--unexpected",)),
                "wrong_scratch": dataclasses.replace(complete, scratch_path="/tmp"),
                "missing_limit": dataclasses.replace(
                    complete, limits={k: v for k, v in limits.items() if k != "process_limit"}
                ),
                "wrong_limit": dataclasses.replace(
                    complete, limits={**limits, "memory_limit_bytes": 1}
                ),
            }

            real_sha256_file = self.harness.sha256_file

            def fake_sha256_file(path: pathlib.Path) -> str:
                if pathlib.Path(path) == copied:
                    return VISOR_SHA256
                return real_sha256_file(path)

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(self.harness, "sha256_file", side_effect=fake_sha256_file), \
                    mock.patch.object(self.harness, "ARTIFACTS_DIR", (tmp / "no-artifacts").resolve()):
                admitted = self.harness.admit_case(
                    dataclasses.replace(spec, execution_approval=complete),
                    bwrap_path=str(bwrap_stub),
                )
                self.assertEqual(admitted[0], "admitted")
                self.assertEqual(admitted[1], "ok")
                for name, approval in incomplete_variants.items():
                    with self.subTest(variant=name):
                        status, reason, _ = self.harness.admit_case(
                            dataclasses.replace(spec, execution_approval=approval),
                            bwrap_path=str(bwrap_stub),
                        )
                        self.assertEqual(status, "not-run")
                        self.assertEqual(
                            reason,
                            "captured_artifact_requires_separate_execution_approval",
                        )

    def test_legacy_execution_approval_without_envelope_is_refused(self) -> None:
        legacy = self.harness.ExecutionApproval(
            approval_id="legacy-approval",
            bounded_question="legacy approval without envelope fields",
            target_sha256=VISOR_SHA256,
            fixture_sha256=self.manifest["fixtures"][0]["sha256"],
            policy_id=self.harness.POLICY_ID,
            approved_by="reviewer",
        )
        self.assertEqual(legacy.command, "")
        self.assertEqual(legacy.args, ())
        self.assertEqual(legacy.scratch_path, "")
        self.assertIsNone(legacy.limits)
        spec = self.harness.CaseSpec(
            case_id="legacy_approval_probe",
            bounded_question=legacy.bounded_question,
            target_path=pathlib.Path("/tmp/target"),
            expected_target_sha256=VISOR_SHA256,
            independent_path=pathlib.Path("/tmp/independent"),
            expected_independent_sha256="0" * 64,
            fixture_path=pathlib.Path("/tmp/fixture"),
            expected_fixture_sha256=legacy.fixture_sha256,
        )
        self.assertFalse(
            self.harness._approval_matches(
                legacy, spec, VISOR_SHA256, legacy.fixture_sha256
            )
        )

    def test_admission_fails_closed_with_explicit_no_sandbox_reason(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        with tempfile.TemporaryDirectory(prefix="re003-no-sandbox-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            target_sha = sha256_bytes(target.read_bytes())
            independent_sha = sha256_bytes(independent.read_bytes())
            spec = self.harness.CaseSpec(
                case_id="fail_closed_no_sandbox",
                bounded_question="RE-003 no-sandbox fail-closed portability control",
                target_path=target,
                expected_target_sha256=target_sha,
                independent_path=independent,
                expected_independent_sha256=independent_sha,
                fixture_path=PACKET_DIR / fixture_entry["path"],
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
            )

            # Deterministic blocker set regardless of platform/check order.
            with mock.patch.object(self.harness.platform, "machine", return_value="arm64"):
                self.assertEqual(
                    self.harness.sandbox_preflight_blockers(str(bwrap_stub)),
                    ["unsupported_arch:arm64"],
                )
            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(self.harness.shutil, "which", return_value=None):
                self.assertEqual(
                    self.harness.sandbox_preflight_blockers(),
                    ["missing_isolation_facility:bwrap"],
                )

            cases = (
                (
                    "arm64",
                    ["unsupported_arch:arm64", "missing_isolation_facility:bwrap"],
                    "no_sandbox:unsupported_arch:arm64,missing_isolation_facility:bwrap",
                ),
                (
                    "x86_64",
                    ["missing_isolation_facility:bwrap"],
                    "missing_isolation_facility:bwrap",
                ),
            )
            for arch, expected_blockers, expected_reason in cases:
                with self.subTest(arch=arch):
                    with mock.patch.object(
                        self.harness.platform, "machine", return_value=arch
                    ), mock.patch.object(
                        self.harness.shutil, "which", return_value=None
                    ), mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                        status, reason, meta = self.harness.admit_case(spec)
                        self.assertEqual(status, "failed")
                        self.assertEqual(reason, expected_reason)
                        self.assertEqual(meta["isolation_blockers"], expected_blockers)
                        self.assertFalse(meta["sandbox_available"])
                        self.assertEqual(meta["architecture"], arch)
                        record = self.harness.execute_case(spec)
                        self.assertEqual(record["outcome"], "failed")
                        self.assertEqual(record["runs"], {})
                        self.assertEqual(
                            record["admission"]["reason"], expected_reason
                        )

    def test_single_isolation_blocker_preserves_legacy_reason(self) -> None:
        # Upstream tests/test_offline_differential_harness_115.py expects the
        # original single-blocker reason string on an x86-64 host without bwrap.
        with mock.patch.object(
            self.harness.platform, "machine", return_value="x86_64"
        ), mock.patch.object(self.harness.shutil, "which", return_value=None):
            self.assertEqual(
                self.harness.sandbox_preflight_blockers(),
                ["missing_isolation_facility:bwrap"],
            )
            self.assertEqual(
                self.harness.isolation_failure_reason(
                    self.harness.sandbox_preflight_blockers()
                ),
                "missing_isolation_facility:bwrap",
            )
        with tempfile.TemporaryDirectory(prefix="re003-single-blocker-") as td:
            stub = pathlib.Path(td) / "bwrap-placeholder"
            stub.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch.object(
                self.harness.platform, "machine", return_value="arm64"
            ):
                self.assertEqual(
                    self.harness.isolation_failure_reason(
                        self.harness.sandbox_preflight_blockers(str(stub))
                    ),
                    "unsupported_arch:arm64",
                )

    def test_self_test_reports_blocked_no_sandbox_without_claiming_execution(self) -> None:
        with mock.patch.object(
            self.harness.platform, "machine", return_value="arm64"
        ), mock.patch.object(self.harness.shutil, "which", return_value=None):
            summary = self.harness.run_self_test()
        self.assertEqual(summary["self_test_status"], "blocked_no_sandbox")
        self.assertFalse(summary["sandbox_available"])
        self.assertEqual(summary["target_execution_status"], "not-run")
        self.assertEqual(summary["captured_artifact_approval_status"], "not-run")
        self.assertEqual(summary["controls_passed"], 0)
        self.assertEqual(summary["controls_total"], 0)
        self.assertEqual(summary["controls"], [])
        self.assertEqual(
            summary["isolation_blockers"],
            ["unsupported_arch:arm64", "missing_isolation_facility:bwrap"],
        )
        self.assertTrue(summary["admission_reason"].startswith("no_sandbox:"))
        self.assertIn("no process was launched", summary["note"])

    def test_host_and_target_limitations_recorded_honestly(self) -> None:
        env = self.manifest["validation_environment"]
        self.assertEqual(env["executable_sandbox_validation"], "not-run")
        self.assertFalse(env["target_artifact_hydrated"])
        self.assertEqual(env["sandbox_tool_bwrap"], "absent")
        self.assertTrue(env["no_sandbox"])
        self.assertTrue(env["no_sandbox_reason"].startswith("no_sandbox:"))
        self.assertEqual(env["offline_tests_launch_processes"], 0)
        self.assertIn("Git LFS pointer", env["target_artifact_note"])
        self.assertIn("ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e", env["target_artifact_note"])

        host = self.records["host_validation"]
        self.assertFalse(host["sandbox_available"])
        self.assertFalse(host["sandbox_execution_claimed"])
        self.assertFalse(host["executable_validation_claimed"])
        self.assertEqual(host["target_execution_status"], "not-run")
        self.assertEqual(host["captured_artifact_approval_status"], "not-run")
        self.assertEqual(host["offline_tests_launch_processes"], 0)
        self.assertFalse(host["target_artifact"]["hydrated"])
        self.assertFalse(host["target_artifact"]["git_lfs_available"])
        self.assertEqual(
            host["target_artifact"]["lfs_pointer_on_disk_sha256"],
            "ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e",
        )
        self.assertTrue(host["admission_reason_no_sandbox"].startswith("no_sandbox:"))

        controls = {c["control"]: c for c in self.records["fixture_identity_controls"]}
        f7 = controls["F7_fail_closed_no_sandbox_across_platforms"]
        self.assertEqual(f7["actual"], "failed")
        self.assertEqual(f7["processes_launched"], 0)
        self.assertEqual(
            f7["isolation_blockers"],
            ["unsupported_arch:arm64", "missing_isolation_facility:bwrap"],
        )
        f8 = controls["F8_self_test_blocked_no_sandbox_without_execution"]
        self.assertEqual(f8["actual"], "blocked_no_sandbox")
        self.assertEqual(f8["controls_passed"], 0)
        self.assertEqual(f8["processes_launched"], 0)

    def test_forbidden_env_deny_by_default_allowlist_covers_bare_names(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        for allowed_key in ("LC_ALL", "TZ", "PATH"):
            self.assertFalse(self.harness._is_forbidden_env_key(allowed_key))
        forbidden_keys = [
            "TOKEN",
            "SECRET",
            "PASSWORD",
            "PROXY",
            "token",
            "Secret",
            "password",
            "Proxy",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "PRIVATE_KEY",
            "HTTP_PROXY",
            "ARBITRARY_UNREVIEWED_VAR",
        ]
        for key in forbidden_keys:
            with self.subTest(forbidden_key=key):
                self.assertTrue(self.harness._is_forbidden_env_key(key))

        with tempfile.TemporaryDirectory(prefix="re003-env-allowlist-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            base = dict(
                bounded_question="RE-003 deny-by-default env allowlist",
                target_path=target,
                expected_target_sha256=sha256_bytes(target.read_bytes()),
                independent_path=independent,
                expected_independent_sha256=sha256_bytes(independent.read_bytes()),
                fixture_path=PACKET_DIR / fixture_entry["path"],
                expected_fixture_sha256=fixture_entry["sha256"],
                fixture_format="json",
            )
            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                allowed_status, allowed_reason, _ = self.harness.admit_case(
                    self.harness.CaseSpec(
                        case_id="env_reviewed_allowlist",
                        env_allowlist=(("LC_ALL", "C"), ("TZ", "UTC"), ("PATH", "/usr/bin:/bin")),
                        **base,
                    ),
                    bwrap_path=str(bwrap_stub),
                )
                bare_records = {
                    key: self.harness.execute_case(
                        self.harness.CaseSpec(
                            case_id=f"env_forbidden_{key}",
                            env_allowlist=(("LC_ALL", "C"), (key, "redacted")),
                            **base,
                        ),
                        bwrap_path=str(bwrap_stub),
                    )
                    for key in ("TOKEN", "SECRET", "PASSWORD", "PROXY", "token", "Secret")
                }

        self.assertEqual((allowed_status, allowed_reason), ("admitted", "ok"))
        for key, record in bare_records.items():
            with self.subTest(key=key):
                self.assertEqual(record["outcome"], "rejected")
                self.assertEqual(record["admission"]["reason"], f"forbidden_env_var:{key}")
                self.assertEqual(record["runs"], {})

    def test_oversized_fixture_rejected_before_full_read(self) -> None:
        fixture_entry = self.manifest["fixtures"][0]
        max_bytes = 32
        with tempfile.TemporaryDirectory(prefix="re003-oversized-test-") as td:
            tmp = pathlib.Path(td)
            target = tmp / "target_stub.txt"
            independent = tmp / "independent_stub.txt"
            bwrap_stub = tmp / "bwrap-placeholder"
            target.write_text("synthetic target stub; not executed\n", encoding="utf-8")
            independent.write_text("synthetic independent stub; not executed\n", encoding="utf-8")
            bwrap_stub.write_text("#!/bin/sh\n", encoding="utf-8")
            oversized = tmp / "oversized.json"
            oversized.write_bytes(b'{"a": 1}' + b" " * (4096 - 8))
            self.assertGreater(oversized.stat().st_size, max_bytes)

            spec = self.harness.CaseSpec(
                case_id="oversized_fixture_stats_first",
                bounded_question="RE-003 oversized fixture pre-read rejection",
                target_path=target,
                expected_target_sha256=sha256_bytes(target.read_bytes()),
                independent_path=independent,
                expected_independent_sha256=sha256_bytes(independent.read_bytes()),
                fixture_path=oversized,
                expected_fixture_sha256=sha256_bytes(oversized.read_bytes()),
                fixture_format="json",
                max_fixture_bytes=max_bytes,
            )

            real_open = pathlib.Path.open

            def no_open_for_oversized(self, *args, **kwargs):
                if pathlib.Path(self).resolve() == oversized.resolve():
                    raise AssertionError(
                        "oversized fixture was opened before stat-size rejection"
                    )
                return real_open(self, *args, **kwargs)

            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(pathlib.Path, "open", no_open_for_oversized), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                stat_record = self.harness.execute_case(spec, bwrap_path=str(bwrap_stub))

            self.assertEqual(stat_record["outcome"], "rejected")
            self.assertEqual(stat_record["admission"]["reason"], "oversized_fixture")
            self.assertEqual(stat_record["runs"], {})
            self.assertEqual(stat_record["metadata"]["fixture_len"], 4096)

            # Defensive bounded read: if stat is raced/stale and reports <= max,
            # admission reads at most max_fixture_bytes + 1 bytes, never the file fully.
            raced = tmp / "raced-oversized.json"
            raced.write_bytes(b'{"a": 1}' + b" " * (4096 - 8))
            real_stat = pathlib.Path.stat
            observed_read_sizes: list[int] = []

            class BoundedReadProxy:
                def __init__(self, fh):
                    self.fh = fh

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    self.fh.close()
                    return False

                def read(self, size=-1):
                    observed_read_sizes.append(size)
                    if size < 0 or size > max_bytes + 1:
                        raise AssertionError(
                            f"bounded fixture read requested {size} bytes, expected <= {max_bytes + 1}"
                        )
                    return self.fh.read(size)

            # os.path.realpath, not Path.resolve: on Python 3.12 resolve() calls the patched
            # Path.stat and recurses.
            raced_real = os.path.realpath(raced)

            def raced_stat(self, *args, **kwargs):
                if os.path.realpath(self) == raced_real:
                    real_st = real_stat(self, *args, **kwargs)
                    return types.SimpleNamespace(
                        st_size=max_bytes,
                        st_mode=real_st.st_mode,
                    )
                return real_stat(self, *args, **kwargs)

            def raced_open(self, *args, **kwargs):
                fh = real_open(self, *args, **kwargs)
                if os.path.realpath(self) == raced_real:
                    return BoundedReadProxy(fh)
                return fh

            raced_spec = dataclasses.replace(
                spec,
                case_id="oversized_fixture_bounded_read",
                fixture_path=raced,
                expected_fixture_sha256=sha256_bytes(raced.read_bytes()),
            )
            with mock.patch.object(self.harness.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(pathlib.Path, "stat", raced_stat), \
                    mock.patch.object(pathlib.Path, "open", raced_open), \
                    mock.patch.object(
                        self.harness,
                        "run_isolated",
                        side_effect=AssertionError("process must not launch"),
                    ):
                raced_record = self.harness.execute_case(raced_spec, bwrap_path=str(bwrap_stub))

            self.assertEqual(raced_record["outcome"], "rejected")
            self.assertEqual(raced_record["admission"]["reason"], "oversized_fixture")
            self.assertEqual(raced_record["runs"], {})
            self.assertEqual(observed_read_sizes, [max_bytes + 1])
            self.assertEqual(raced_record["metadata"]["fixture_len"], max_bytes + 1)

    def test_unlisted_extra_file_rejected_and_all_files_scanned_for_binary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="re003-unlisted-test-") as td:
            copy = pathlib.Path(td) / "packet"
            shutil.copytree(PACKET_DIR, copy)
            verify_sha256_manifest(copy / "MANIFEST.sha256")
            scanned = scan_packet_files_text_only(copy)
            expected_files = {
                p.relative_to(copy).as_posix()
                for p in sorted(copy.rglob("*"))
                if p.is_file()
            }
            self.assertEqual(set(scanned), expected_files)

            extra_text = copy / "unlisted-note.txt"
            extra_text.write_text("benign unlisted text file\n", encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, "unlisted file"):
                verify_sha256_manifest(copy / "MANIFEST.sha256")
            self.assertIn("unlisted-note.txt", scan_packet_files_text_only(copy))
            extra_text.unlink()

            binary_payloads = {
                "unlisted-extra-elf.bin": b"\x7fELF\x02\x01\x01\x00 not in manifest\n",
                "unlisted-extra-macho.bin": b"\xcf\xfa\xed\xfe\x00\x00\x00\x00 not in manifest\n",
                "unlisted-extra-nul.bin": b"text with embedded NUL\x00 not in manifest\n",
            }
            for name, payload in binary_payloads.items():
                with self.subTest(unlisted_binary=name):
                    extra_bin = copy / name
                    extra_bin.write_bytes(payload)
                    with self.assertRaisesRegex(AssertionError, "unlisted file"):
                        verify_sha256_manifest(copy / "MANIFEST.sha256")
                    with self.assertRaisesRegex(
                        AssertionError, "binary|ELF|NUL"
                    ):
                        scan_packet_files_text_only(copy)
                    extra_bin.unlink()

            verify_sha256_manifest(copy / "MANIFEST.sha256")

    def test_claim_evidence_ledger_digest_table_matches_current_artifacts(self) -> None:
        ledger_path = PACKET_DIR / "CLAIM_EVIDENCE_LEDGER.md"
        ledger_text = ledger_path.read_text(encoding="utf-8")
        row_pattern = re.compile(
            r"^\|\s*`([^`]+)`(?:\s*\([^)]*\))?\s*\|\s*`([0-9a-f]{64})`\s*\|$"
        )
        rows: dict[str, str] = {}
        for line in ledger_text.splitlines():
            match = row_pattern.match(line.strip())
            if match:
                rows[match.group(1)] = match.group(2)

        expected_paths = {
            "research/work-items/RE-003-node115-offline-differential-fixtures/manifest.json",
            "research/work-items/RE-003-node115-offline-differential-fixtures/fixtures/synthetic-int-sum.json",
            "research/work-items/RE-003-node115-offline-differential-fixtures/fixtures/synthetic-int-boundary.json",
            "research/work-items/RE-003-node115-offline-differential-fixtures/README.md",
            "research/work-items/RE-003-node115-offline-differential-harness/README.md",
            "research/work-items/RE-003-node115-offline-differential-harness/harness.py",
            "research/work-items/RE-003-node115-offline-differential-harness/records.json",
            "tests/test_offline_differential_fixtures_115.py",
            "research/work-items/RE-003-node115-offline-differential-protocol/README.md",
        }
        self.assertEqual(set(rows), expected_paths)
        for rel_path, expected_digest in rows.items():
            with self.subTest(artifact=rel_path):
                artifact_path = REPO_ROOT / rel_path
                self.assertTrue(artifact_path.is_file(), rel_path)
                self.assertEqual(
                    sha256_bytes(artifact_path.read_bytes()),
                    expected_digest,
                    f"ledger digest drift for {rel_path}",
                )

        manifest_entries = {
            line.split(None, 1)[1].strip().lstrip("*")
            for line in (PACKET_DIR / "MANIFEST.sha256")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        }
        self.assertIn("CLAIM_EVIDENCE_LEDGER.md", manifest_entries)

        # Every test name cited in the claim-to-evidence map must exist in this suite.
        claim_map = ledger_text.split("## Claim-to-evidence map", 1)[1].split(
            "## Commands and raw outcomes", 1
        )[0]
        cited_tests = set(re.findall(r"`(test_[A-Za-z0-9_]+)`", claim_map))
        self.assertGreaterEqual(len(cited_tests), 20)
        defined_tests = set(
            re.findall(r"^    def (test_[A-Za-z0-9_]+)\(", pathlib.Path(__file__).read_text(encoding="utf-8"), re.M)
        )
        self.assertEqual(cited_tests - defined_tests, set())

        # Mandatory dropped/falsified/unvalidated disclosures and V1-V6 dispositions.
        for marker in (
            "No captured executable execution",
            "Former wrong visor digest is falsified/dropped",
            "b779b44d",
            "No real sandbox isolation validation on this host",
            "RE-008 and RE-006 are non-PR supporting context",
            "| V1 ",
            "| V2 ",
            "| V3 ",
            "| V4 ",
            "| V5 ",
            "| V6 ",
        ):
            with self.subTest(disclosure=marker):
                self.assertIn(marker, ledger_text)

        # RE-008/RE-006 materials stay outside this single bounded RE-003 packet.
        for directory in (PACKET_DIR, HARNESS_DIR):
            for path in sorted(directory.rglob("*")):
                rel = path.relative_to(directory).as_posix()
                self.assertNotIn("RE-008", rel)
                self.assertNotIn("RE-006", rel)
        packet_binding = self.records["fixture_packet"]["manifest_path"]
        self.assertEqual(
            packet_binding,
            "research/work-items/RE-003-node115-offline-differential-fixtures/manifest.json",
        )

    def test_manifests_verify_and_packet_is_text_only(self) -> None:
        verify_sha256_manifest(PACKET_DIR / "MANIFEST.sha256")
        verify_sha256_manifest(HARNESS_DIR / "MANIFEST.sha256")

        scanned = scan_packet_files_text_only(PACKET_DIR)
        actual_files = {
            p.relative_to(PACKET_DIR).as_posix()
            for p in sorted(PACKET_DIR.rglob("*"))
            if p.is_file()
        }
        self.assertEqual(set(scanned), actual_files)


if __name__ == "__main__":
    unittest.main()
