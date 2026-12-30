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
    / "RE-009-i3923-state-save-and-link"
)

sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class TestAbciI3923SaveAndLink115(unittest.TestCase):
    def test_verify_committed_and_mutations(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "save_link.py"), "--verify-only"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn(
            "Verified committed 3/3 ABCI save_and_link FDEs (3928 B, 126 relocs, 3424/3424 non-reloc equal).",
            res.stdout,
        )

    def test_byte_progress_compare_and_corruption_controls(self) -> None:
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(
            hashlib.sha256(node).hexdigest(),
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        compiled = json.loads((PACKET_DIR / "compiled.json").read_text(encoding="utf-8"))
        self.assertEqual(len(compiled["records"]), 3)
        self.assertEqual(
            compiled["negative_controls"]["unscoped_slot"]["status"],
            "rejected-extent-mismatch",
        )
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        self.assertEqual(len(bodies), 1306 + 1311)

        text_sec = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        expected = [
            (0x22ED1F0, 1306, 1138),
            (0x5485A60, 1311, 1143),
            (0x5485F80, 1311, 1143),
        ]
        for rec, (start, length, nonrel) in zip(compiled["records"], expected):
            self.assertEqual(rec["start"], start)
            self.assertEqual(rec["end"], start + length)
            self.assertEqual(len(rec["relocations"]), 42)
            self.assertEqual(len(rec["links"]), 42)
            file_off = text_sec["offset"] + start - text_sec["address"]
            native = node[file_off : file_off + length]
            src = bodies[rec["source_offset"] : rec["source_offset"] + rec["source_length"]]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
            self.assertEqual(hashlib.sha256(src).hexdigest(), rec["source_body_sha256"])

            cmp_res = byte_progress.compare(src, native, rec["relocations"])
            self.assertTrue(cmp_res["relocation_qualified"])
            self.assertEqual(cmp_res["bytes"], length)
            self.assertEqual(cmp_res["relocation_bytes"], 168)
            self.assertEqual(cmp_res["equal_non_relocation_bytes"], nonrel)
            self.assertEqual(cmp_res["non_relocation_difference_offsets"], [])

            # Corruption control 1: opcode flip rejected.
            bad = byte_progress.compare(bytes([src[0] ^ 1]) + src[1:], native, rec["relocations"])
            self.assertFalse(bad["relocation_qualified"])
            self.assertEqual(bad["non_relocation_difference_offsets"], [0])

            # Corruption control 2: omitting a relocation fails qualification.
            dropped = byte_progress.compare(src, native, rec["relocations"][1:])
            self.assertFalse(dropped["relocation_qualified"])
            self.assertTrue(len(dropped["non_relocation_difference_offsets"]) > 0)

    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-state-save-and-link/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'compiled.json', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/lib.rs', 'probe/src/main.rs', 'save_link.py'])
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
