"""Regression & post-promotion-safe verification for RE-006-i3915-orderbook-relocations-wave2 (#3915)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-006-i3915-orderbook-relocations-wave2"
COMP_PATH = PACKET_DIR / "comparison.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
REBUILD_PY = PACKET_DIR / "rebuild.py"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PLACED_SHA256 = "e64db2972385499bba8fa174e5ac983ee8701731883844d35d8ac7153e853e0a"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestOrderbookI3915RelocationsWave2(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        cls.placed = PLACED_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        lines = [l.strip() for l in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 5)
        listed = set()
        for line in lines:
            digest, rel = line.split("  ", 1)
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing file in manifest: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        for req in ("rebuild.py", "specs.json", "comparison.json", "placed.bin", "evidence.md"):
            self.assertIn(req, listed)

        for fname in ("comparison.json", "specs.json", "evidence.md", "rebuild.py"):
            raw = (PACKET_DIR / fname).read_text(encoding="utf-8")
            for tok in ("/home/", "/srv/", "/tmp/", "gh" + "p_", "github" + "_pat_", "PRIVATE " + "KEY-----"):
                self.assertNotIn(tok, raw, f"Unexpected leak {tok!r} in {fname}")

    def test_schema_zero_peeking_and_negative_controls(self) -> None:
        c = self.comp
        self.assertEqual(c["packet_id"], "RE-006-i3915-orderbook-relocations-wave2")
        self.assertEqual(c["issue"], "#3915")
        self.assertEqual(c["component"], "orderbook")
        self.assertEqual(c["target_sha256"], TARGET_SHA256)
        self.assertEqual(c["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(c["zero_peeking"]["witness_target_overlap"], 0)
        self.assertEqual(c["zero_peeking"]["placed_by_rule"], {'elf_got_dyn': 112, 'elf_plt': 73, 'non_s5_sym': 498, 'tmpl_got_glob_dat': 107, 'tmpl_got_rel_runtime': 581, 'tmpl_plt': 163})

        s = c["summary"]
        self.assertEqual(s["window_count"], 286)
        self.assertEqual(s["total_bytes"], 464921)
        self.assertEqual(s["placed_reloc_count"], 1534)
        self.assertEqual(s["raw_equal_gain_bytes"], 5825)
        self.assertEqual(s["newly_raw_equal_windows"], 5)
        self.assertEqual(s["non_reloc_diff_bytes"], 0)
        self.assertEqual(s["placed_bin_sha256"], PLACED_SHA256)
        self.assertEqual(hashlib.sha256(self.placed).hexdigest(), PLACED_SHA256)

        witness_vas = {int(v, 16) for v in c["witness_vas"]}
        recs = c["records"]
        self.assertEqual(len(recs), 286)
        seen: set[int] = set()
        for rec in recs:
            start = rec["start"]
            end = rec["end"]
            length = rec["length"]
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertEqual(end - start, length)
            self.assertNotIn(start, seen)
            self.assertNotIn(start, witness_vas)
            seen.add(start)
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)
            self.assertGreater(rec["raw_equal_gain_bytes"], 0)
            off = rec["source_offset"]
            sl = self.placed[off : off + length]
            self.assertEqual(len(sl), length)
            self.assertEqual(hashlib.sha256(sl).hexdigest(), rec["source_body_sha256"])
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["offset"], int)
                self.assertEqual(rel["width"], 4)

        nc = c["negative_controls"]
        self.assertEqual(nc["truncation"]["status"], "detected")
        self.assertEqual(nc["va_plus_1_shift"]["detected"], nc["va_plus_1_shift"]["checked"])
        self.assertEqual(nc["tva_plus_4_perturb"]["detected"], nc["tva_plus_4_perturb"]["checked"])
        self.assertEqual(nc["non_reloc_bitflip"]["detected"], nc["non_reloc_bitflip"]["checked"])
        self.assertEqual(nc["reversibility"]["verified"], 286)

    def test_deterministic_double_build_check(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", "-O", str(REBUILD_PY), "--check", "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, msg=f"rebuild.py failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        self.assertIn("PASS RE-006-i3915-orderbook-relocations-wave2", r.stdout)


if __name__ == "__main__":
    unittest.main()
