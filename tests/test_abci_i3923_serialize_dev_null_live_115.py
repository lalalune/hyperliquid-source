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
    / "RE-009-i3923-state-serialize-dev-null-live"
)

sys.path.insert(0, str(REPO / "tools"))
import byte_progress
import elf_index


class TestAbciI3923SerializeDevNullLive115(unittest.TestCase):
    def test_verify_committed_and_mutations(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "serialize_live.py"), "--verify-only"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn(
            "Verified committed 1/1 ABCI serialize_dev_null_live FDE (1518 B, 52 relocs, 1310/1310 non-reloc equal).",
            res.stdout,
        )

    def test_byte_progress_compare_and_corruption_controls(self) -> None:
        node = (REPO / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(
            hashlib.sha256(node).hexdigest(),
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        compiled = json.loads((PACKET_DIR / "compiled.json").read_text(encoding="utf-8"))
        self.assertEqual(len(compiled["records"]), 1)
        self.assertEqual(
            compiled["negative_controls"]["map_err_inline"]["status"],
            "rejected-extent-mismatch",
        )
        self.assertEqual(
            compiled["negative_controls"]["map_err_inline"]["compiled_length"],
            1582,
        )
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        self.assertEqual(len(bodies), 1518)

        text_sec = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
        rec = compiled["records"][0]
        self.assertEqual(rec["start"], 0x26A2C80)
        self.assertEqual(rec["end"], 0x26A326E)
        self.assertEqual(len(rec["relocations"]), 52)
        self.assertEqual(len(rec["links"]), 52)

        file_off = text_sec["offset"] + rec["start"] - text_sec["address"]
        native = node[file_off : file_off + 1518]
        src = bodies[rec["source_offset"] : rec["source_offset"] + rec["source_length"]]
        self.assertEqual(hashlib.sha256(native).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(src).hexdigest(), rec["source_body_sha256"])

        cmp_res = byte_progress.compare(src, native, rec["relocations"])
        self.assertTrue(cmp_res["relocation_qualified"])
        self.assertEqual(cmp_res["bytes"], 1518)
        self.assertEqual(cmp_res["relocation_bytes"], 208)
        self.assertEqual(cmp_res["equal_non_relocation_bytes"], 1310)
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
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'compiled.json', 'offline.log', 'serialize_live.py', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base_crate/Cargo.toml', 'probe/base_crate/src/lib.rs', 'probe/l1_devnull/Cargo.toml', 'probe/l1_devnull/src/lib.rs', 'probe/app/Cargo.toml', 'probe/app/src/main.rs'})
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
