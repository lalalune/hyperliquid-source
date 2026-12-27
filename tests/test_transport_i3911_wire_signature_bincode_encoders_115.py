"""Regression tests for RE-012-i3911-wire-signature-bincode-encoders on Node #115."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp
from elf_index import sections

PACKET = ROOT / "research/work-items/RE-012-i3911-wire-signature-bincode-encoders"


def _load_verify():
    spec = importlib.util.spec_from_file_location("wire_sig_verify", PACKET / "verify.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _has_rustc_195() -> bool:
    if shutil.which("rustc") is None:
        return False
    res = subprocess.run(
        ["rustc", "+1.95.0", "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return res.returncode == 0 and "1.95.0" in res.stdout


class TransportI3911WireSignatureBincodeEncodersTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_verify()
        cls.comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.unlinked = (PACKET / "unlinked.bin").read_bytes()
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.target = (ROOT / cls.mod.TARGET_REL).read_bytes()
        cls.text = next(s for s in sections(cls.target) if s["name"] == ".text")

    def test_manifest_sha256_integrity_and_forbid_unsafe(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'comparison.json', 'link.rs', 'placed.bin', 'unlinked.bin', 'verify.py', 'wire_sig_lib.rs'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [
            ln.strip()
            for ln in manifest.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")
        for rs_name in ("wire_sig_lib.rs", "link.rs"):
            src = (PACKET / rs_name).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", src, rs_name)

    def test_exact_match_reversibility_and_negative_controls(self) -> None:
        s = self.comp["summary"]
        self.assertEqual(s["matched_windows"], 2)
        self.assertEqual(s["matched_bytes"], 621)
        self.assertEqual(s["full_raw_equal_windows"], 2)
        self.assertEqual(s["full_raw_equal_bytes"], 621)
        self.assertEqual(s["placed_relocations"], 11)
        self.assertEqual(s["surviving_relocations"], 0)
        self.assertEqual(s["non_relocation_diffs"], 0)

        for rec in self.comp["records"]:
            start, end = rec["start"], rec["end"]
            n = end - start
            pbytes = self.placed[rec["source_offset"] : rec["source_offset"] + n]
            ubytes = self.unlinked[rec["unlinked_offset"] : rec["unlinked_offset"] + n]
            self.assertEqual(bp.digest(pbytes), rec["source_body_sha256"])
            self.assertEqual(bp.digest(ubytes), rec["unlinked_body_sha256"])

            t_off = self.text["offset"] + (start - self.text["address"])
            tbytes = self.target[t_off : t_off + n]
            self.assertEqual(pbytes, tbytes, rec["id"])
            self.assertTrue(bp.compare(pbytes, tbytes, [])["raw_equal"], rec["id"])

            # Control 1: +4-byte shifted target window fails exact match.
            self.assertNotEqual(
                pbytes,
                self.target[t_off + 4 : t_off + 4 + n],
                f"+4 window shift matched {rec['id']}",
            )

            # Control 2 & 3: Reversibility to unlinked bytes + +8-byte reloc shift on every slot.
            rev = bytearray(pbytes)
            for slot in rec["placed_relocations"]:
                so = slot["offset"]
                rev[so : so + 4] = bytes.fromhex(slot["prior_field_hex"])
                bad_disp = (slot["destination_va"] + 8) + slot["addend"] - (start + so)
                self.assertNotEqual(
                    struct.pack("<i", bad_disp),
                    tbytes[so : so + 4],
                    f"+8 relocation shift matched in {rec['id']}@{so}",
                )
            self.assertEqual(bytes(rev), ubytes, rec["id"])

            # Control 4: 1-bit flip breaks raw equality.
            corrupt = bytearray(pbytes)
            corrupt[rec["placed_relocations"][0]["offset"]] ^= 0x01
            self.assertFalse(
                bp.compare(bytes(corrupt), tbytes, [])["raw_equal"],
                f"1-bit corruption did not fail for {rec['id']}",
            )

    def test_deterministic_double_build_and_staged_coverage(self) -> None:
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        existing = [w for w in reg["windows"] if w.get("target") == "node115"]
        already = {w["id"] for w in existing}
        for rec in self.comp["records"]:
            if rec["id"] in already:
                continue
            for ew in existing:
                self.assertTrue(
                    ew["end"] <= rec["start"] or ew["start"] >= rec["end"],
                    f"overlap with existing {ew['id']}",
                )

        if _has_rustc_195():
            unlinked, placed, comp, comp_bytes, delta = self.mod.build_and_verify(
                ROOT, double_build=True
            )
            self.assertEqual(unlinked, self.unlinked)
            self.assertEqual(placed, self.placed)
            self.assertEqual(comp_bytes, (PACKET / "comparison.json").read_bytes())
            self.assertEqual(comp["summary"], self.comp["summary"])
            res = self.mod.stage_check(ROOT, delta)
            self.assertEqual(res["staged_transport_raw_equal_windows"], 2)
            self.assertEqual(res["staged_transport_raw_equal_bytes"], 621)
        else:
            comps = json.loads(
                (ROOT / "research/components.json").read_text(encoding="utf-8")
            )["components"]
            delta_windows = [
                {
                    "id": rec["id"],
                    "component": "transport",
                    "target": "node115",
                    "start": rec["start"],
                    "end": rec["end"],
                    "target_body_sha256": rec["target_body_sha256"],
                    "label": rec["label"],
                    "evidence": f"{self.mod.PACKET_REL}/comparison.json",
                    "source": {
                        "path": f"{self.mod.PACKET_REL}/placed.bin",
                        "encoding": "binary",
                        "offset": rec["source_offset"],
                        "body_sha256": rec["source_body_sha256"],
                    },
                    "relocations": None,
                }
                for rec in self.comp["records"]
            ]
            mini = {
                "schema_version": reg["schema_version"],
                "targets": reg["targets"],
                "evidence_sha256": {
                    f"{self.mod.PACKET_REL}/comparison.json": bp.digest(
                        (PACKET / "comparison.json").read_bytes()
                    ),
                    f"{self.mod.PACKET_REL}/placed.bin": bp.digest(self.placed),
                },
                "windows": delta_windows,
            }
            stage_dir = ROOT / "work/i3911"
            stage_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
            ) as tf:
                json.dump(mini, tf)
                tf.flush()
                cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            self.assertEqual(cov["components"]["transport"]["raw_equal_windows"], 2)
            self.assertEqual(cov["components"]["transport"]["raw_equal_bytes"], 621)


if __name__ == "__main__":
    unittest.main()
