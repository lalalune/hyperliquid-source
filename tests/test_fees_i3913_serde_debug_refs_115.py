"""Tests for RE-001-i3913-fees-serde-debug-refs (Issue #3913, node #115)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO_ROOT
    / "research"
    / "work-items"
    / "RE-001-i3913-fees-serde-debug-refs"
)
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class TestFeesSerdeDebugRefs115(unittest.TestCase):
    def test_manifest_and_deterministic_rebuild(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'previous.json', 'rebuild.py'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        rows = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 5)
        for want, rel in rows:
            target = (PACKET_DIR / rel).resolve()
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(
                hashlib.sha256(target.read_bytes()).hexdigest(),
                want,
                f"Digest mismatch for {rel}",
            )

        # Deterministic offline verification against committed previous.json
        # (works identically both before and after registry merge)
        prev_doc = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
        prev_windows = prev_doc["windows"]
        self.assertEqual(len(prev_windows), 73)

        tmp_reg = REPO_ROOT / "work" / "i3913" / "test-batch2-base.json"
        tmp_reg.parent.mkdir(parents=True, exist_ok=True)
        cur_reg = _load_sharded_registry(REPO_ROOT)
        by_id = {w["id"]: i for i, w in enumerate(cur_reg["windows"])}
        for old_w in prev_windows:
            cur_reg["windows"][by_id[old_w["id"]]] = old_w
        tmp_reg.write_text(json.dumps(cur_reg) + "\n", encoding="utf-8")

        subprocess.check_call(
            [
                sys.executable,
                "-B",
                str(PACKET_DIR / "rebuild.py"),
                "--registry",
                str(tmp_reg),
                "--verify",
            ],
            cwd=REPO_ROOT,
        )

    def test_reversibility_comparison_and_negative_controls(self) -> None:
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed_blob = (PACKET_DIR / "placed.bin").read_bytes()
        prev_windows = json.loads(
            (PACKET_DIR / "previous.json").read_text(encoding="utf-8")
        )["windows"]
        elf_bytes = (REPO_ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes()

        from elf_index import sections

        text = [s for s in sections(elf_bytes) if s["name"] == ".text"][0]

        summary = comp["summary"]
        self.assertEqual(summary["windows_upgraded"], 73)
        self.assertEqual(summary["total_bytes_upgraded_windows"], 33012)
        self.assertEqual(summary["relocations_before"], 803)
        self.assertEqual(summary["relocations_placed"], 269)
        self.assertEqual(summary["relocations_remaining"], 534)
        self.assertEqual(summary["raw_equal_bytes_gain"], 1064)

        bin_cache: dict[str, bytes] = {}
        json_cache: dict[str, dict] = {}
        for rec, prior in zip(comp["records"], prev_windows):
            self.assertEqual(rec["id"], prior["id"])
            off = rec["source_offset"]
            ln = rec["size"]
            placed = placed_blob[off : off + ln]
            self.assertEqual(
                hashlib.sha256(placed).hexdigest(), rec["source_body_sha256"]
            )

            # Verify against target hl-node .text with remaining relocations ONLY
            t_off = text["offset"] + rec["start"] - text["address"]
            target = elf_bytes[t_off : t_off + ln]
            res = byte_progress.compare(placed, target, rec["relocations"])
            self.assertTrue(
                res["relocation_qualified"],
                f"{rec['id']} failed relocation-qualified comparison",
            )
            self.assertEqual(res["raw_equal_bytes"], rec["raw_equal_bytes_after"])

            # Load prior archived bytes and prove exact reversal of placed 4B slots
            sp = prior["source"]["path"]
            if prior["source"].get("encoding", "binary") == "binary":
                if sp not in bin_cache:
                    bin_cache[sp] = (REPO_ROOT / sp).read_bytes()
                poff = prior["source"].get("offset", 0)
                orig = bin_cache[sp][poff : poff + ln]
            else:
                if sp not in json_cache:
                    json_cache[sp] = json.loads((REPO_ROOT / sp).read_text(encoding="utf-8"))
                obj = json_cache[sp]
                for k in prior["source"]["pointer"]:
                    obj = obj[k]
                orig = bytes.fromhex(obj)

            rev = bytearray(placed)
            for pl in rec["placed"]:
                po = pl["offset"]
                rev[po : po + 4] = orig[po : po + 4]
            self.assertEqual(
                hashlib.sha256(bytes(rev)).hexdigest(),
                rec["prior_body_sha256"],
                f"Reversibility failed for {rec['id']}",
            )

            # Negative control: 1-bit flip on byte 0 must fail relocation-qualified check
            corrupted = bytearray(placed)
            corrupted[0] ^= 0x01
            self.assertFalse(
                byte_progress.compare(bytes(corrupted), target, rec["relocations"])[
                    "relocation_qualified"
                ]
            )


if __name__ == "__main__":
    unittest.main()
