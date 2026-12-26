import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO
    / "research"
    / "work-items"
    / "RE-009-i3923-state-restore-height-verify"
)

sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class TestAbciI3923RestoreHeightVerify115(unittest.TestCase):
    def test_verify_committed_and_mutations(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "restore.py"), "--verify-only"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("0x3c12800..0x3c12af5 (757 B, 33 relocs, 625/625 non-reloc equal)", res.stdout)

    def test_byte_progress_compare_and_corruption_controls(self) -> None:
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(
            hashlib.sha256(node).hexdigest(),
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        compiled = json.loads((PACKET_DIR / "compiled.json").read_text(encoding="utf-8"))
        self.assertEqual(len(compiled["records"]), 1)
        rec = compiled["records"][0]
        self.assertEqual(rec["start"], 0x3C12800)
        self.assertEqual(rec["end"], 0x3C12AF5)
        self.assertEqual(len(rec["relocations"]), 33)
        self.assertEqual(len(rec["links"]), 33)
        self.assertEqual(
            rec["negative_controls"]["deferred_tag_drop"]["status"],
            "rejected-extent-mismatch",
        )

        text_sec = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        file_off = text_sec["offset"] + rec["start"] - text_sec["address"]
        native = node[file_off : file_off + (rec["end"] - rec["start"])]
        body = (PACKET_DIR / "bodies.bin").read_bytes()
        self.assertEqual(len(body), 757)
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])

        cmp_res = byte_progress.compare(body, native, rec["relocations"])
        self.assertTrue(cmp_res["relocation_qualified"])
        self.assertEqual(cmp_res["bytes"], 757)
        self.assertEqual(cmp_res["relocation_bytes"], 132)
        self.assertEqual(cmp_res["non_relocation_bytes"], 625)
        self.assertEqual(cmp_res["equal_non_relocation_bytes"], 625)
        self.assertEqual(cmp_res["non_relocation_difference_offsets"], [])

        # Corruption control 1: flipping a non-relocation opcode byte must fail qualification.
        corrupted = bytes([body[0] ^ 1]) + body[1:]
        bad_cmp = byte_progress.compare(corrupted, native, rec["relocations"])
        self.assertFalse(bad_cmp["relocation_qualified"])
        self.assertEqual(bad_cmp["non_relocation_difference_offsets"], [0])

        # Corruption control 2: omitting a relocation must fail qualification.
        dropped = byte_progress.compare(body, native, rec["relocations"][1:])
        self.assertFalse(dropped["relocation_qualified"])
        self.assertTrue(len(dropped["non_relocation_difference_offsets"]) > 0)

    def test_manifest_sha256(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'compiled.json', 'offline.log', 'restore.py', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/lib.rs', 'probe/src/main.rs'})
        res = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
