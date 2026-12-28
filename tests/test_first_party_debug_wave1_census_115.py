"""Tests for RE-001 first-party Debug::fmt + Visitor::expecting Wave-1 census (node #115)."""

from __future__ import annotations

import copy
import importlib.util
import json
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve()
if (HERE.parents[1] / "RE-001-node115-first-party-debug-wave1-census").is_dir():
    PACKET_DIR = HERE.parents[1] / "RE-001-node115-first-party-debug-wave1-census"
    REPO_ROOT = HERE.parents[4]
else:
    REPO_ROOT = HERE.parents[1]
    PACKET_DIR = (
        REPO_ROOT
        / "research"
        / "work-items"
        / "RE-001-node115-first-party-debug-wave1-census"
    )

VERIFY_SCRIPT = PACKET_DIR / "verify.py"
WINDOWS_PATH = PACKET_DIR / "windows.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
SOURCE_PATH = PACKET_DIR / "main.rs"


class FirstPartyDebugWave1Census115Tests(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), "--self-test"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("PASS: 812/812 relocation-qualified, 24816 B", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_unwind_reference_identity_and_overlap_controls(self) -> None:
        spec = importlib.util.spec_from_file_location("debug_census_verify", VERIFY_SCRIPT)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        windows = json.loads(WINDOWS_PATH.read_text())["windows"]
        sibling = verifier.UNWIND_REFERENCE_PACKET
        document = json.loads(
            (REPO_ROOT / "research/work-items" / sibling / "records.json").read_text()
        )
        own_ids = {w["id"] for w in windows}
        references = [r for r in document["rows"] if r.get("window_id") in own_ids]
        self.assertEqual(len(references), 36)
        original = copy.deepcopy(document)
        verifier.validate_unwind_references(document, windows)
        self.assertEqual(document, original)

        # Exercise the actual overlap scanner, including the current registry,
        # against the authentic sibling and each corrupted reference document.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packet = root / sibling
            packet.mkdir()
            path = packet / "records.json"

            def check(doc):
                path.write_text(json.dumps(doc))
                with patch.object(verifier, "WORK_ITEMS_DIR", root):
                    verifier.verify_non_overlap(windows)

            check(document)
            row_index = next(i for i, r in enumerate(document["rows"])
                             if r.get("window_id") in own_ids)
            mutations = {
                "target digest": lambda d: d["target"].update(sha256="0" * 64),
                "schema": lambda d: d.update(schema_version=2),
                "component": lambda d: d.update(component="foundation"),
                "unknown ID": lambda d: d["rows"][row_index].update(
                    window_id="node115-fp-dbg-w1-unknown"),
                "partial overlap": lambda d: d["rows"][row_index].update(
                    end=hex(int(references[0]["end"], 16) - 1)),
                "size": lambda d: d["rows"][row_index].update(size=24),
                "FDE extent": lambda d: d["rows"][row_index].update(fde_range=24),
                "target body": lambda d: d["rows"][row_index].update(
                    target_body_sha256="0" * 64),
                "duplicate reference": lambda d: d["rows"].append(
                    copy.deepcopy(d["rows"][row_index])),
                "unrelated exact claim": lambda d: d["rows"][row_index].update(
                    window_id="unrelated-code-claim"),
                "nested overlap": lambda d: d["rows"][row_index].update(
                    extra={"start": references[0]["start"], "end": references[0]["end"]}),
            }
            for name, mutate in mutations.items():
                with self.subTest(corruption=name):
                    bad = copy.deepcopy(document)
                    mutate(bad)
                    with self.assertRaises(RuntimeError):
                        check(bad)

    def test_windows_schema_and_pure_first_party_invariants(self) -> None:
        rec = json.loads(WINDOWS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            rec["target_binary"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        sm = rec["summary"]
        self.assertEqual(sm["windows"], 812)
        self.assertEqual(sm["total_bytes"], 24816)
        self.assertEqual(sm["by_kind"]["debug_fmt"]["windows"], 16)
        self.assertEqual(sm["by_kind"]["debug_fmt"]["bytes"], 4916)
        self.assertEqual(sm["by_kind"]["visitor_expecting"]["windows"], 796)
        self.assertEqual(sm["by_kind"]["visitor_expecting"]["bytes"], 19900)
        valid_comps = {
            c["id"]
            for c in json.loads((REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        }
        for w in rec["windows"]:
            self.assertIn(w["component"], valid_comps)
            self.assertIn(w["kind"], ("debug_fmt", "visitor_expecting"))
            self.assertEqual(w["non_reloc_diffs"], 0)
            self.assertTrue(w["id"].startswith("node115-fp-dbg-w1-"))
            self.assertNotIn("dependency", w)

    def test_forbid_unsafe_code_on_source(self) -> None:
        src = SOURCE_PATH.read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("unsafe {", src)

    def test_manifest_sha256_valid(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-first-party-debug-wave1-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'REPLAY-3929.md', 'bodies.bin', 'main.rs', 'verify.py', 'windows.json'])
        proc = subprocess.run(
            ["sha256sum", "-c", str(MANIFEST_PATH)],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
