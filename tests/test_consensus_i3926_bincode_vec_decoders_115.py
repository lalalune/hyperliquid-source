import copy
import hashlib
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-008-i3926-consensus-bincode-vec-decoders-115"


class TestConsensusBincodeVecDecoders115(unittest.TestCase):
    def test_manifest_sha256_and_forbid_unsafe(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3926-consensus-bincode-vec-decoders-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bincode_fork.rs', 'bodies.bin', 'consensus_types.rs', 'consensus_vec_decoders.rs', 'offline.log', 'records.json', 'registration.log', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 7)
        for line in lines:
            expected, fname = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {fname}")
        for rs in ("bincode_fork.rs", "consensus_types.rs", "consensus_vec_decoders.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PACKET / rs).read_text())

    def test_live_rebuild_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py")],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("VERIFIED RE-008-i3926-consensus-bincode-vec-decoders-115: 5 FDEs, 3,426 B", proc.stdout)
        self.assertIn("3,190/3,190 non-reloc = 100.00%", proc.stdout)
        self.assertIn("'bit_flip_rejected': 5", proc.stdout)
        self.assertIn("'truncation_rejected': 5", proc.stdout)
        self.assertIn("'reloc_shift_rejected': 5", proc.stdout)
        self.assertIn("'overlap_rejected': True", proc.stdout)

    def test_staging_preserves_serialization_owners_and_rejects_conflicts(self) -> None:
        verifier = runpy.run_path(str(PACKET / "verify.py"))
        select = verifier["registration_windows"]
        bw = verifier["_load_sharded_registry"](REPO)
        rows = json.loads((PACKET / "records.json").read_bytes())["windows"]
        entries = [
            dict(id=w["id"], start=int(w["start"], 16), end=int(w["end"], 16),
                 component="consensus", target="node115",
                 source={"body_sha256": w["source_body_sha256"]},
                 target_body_sha256=w["target_body_sha256"])
            for w in rows
        ]
        # Replay before registration and after applying the two additions.
        own = {w["id"] for w in rows}
        bw["windows"] = [w for w in bw["windows"] if w["id"] not in own]
        added = select(entries, rows, bw)
        self.assertEqual([w["start"] for w in added], [0x5824840, 0x5824C60])
        self.assertEqual(sum(w["end"] - w["start"] for w in added), 1491)
        bw["windows"].extend(added)
        self.assertEqual(select(entries, rows, bw), [])

        owner, = (w for w in bw["windows"] if w["start"] == 0x5824340)
        for change in ({"start": owner["start"] + 1}, {"dependency": "rust-core"},
                       {"target_body_sha256": "0" * 64}, {"source": {"body_sha256": "0" * 64}}):
            changed = {**bw, "windows": [{**owner, **change}]}
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "Conflicting decoder range"):
                select(entries, rows, changed)
        with self.assertRaisesRegex(ValueError, "Multiple owners"):
            select(entries, rows, {**bw, "windows": [owner, owner]})
        for key in ("offset", "type", "target_va", "got_relative_target"):
            damaged = copy.deepcopy(rows)
            slot = next(r for r in damaged[0]["relocations"] if "got_relative_target" in r)
            slot[key] = "0x0" if isinstance(slot[key], str) else 0
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "Conflicting decoder relocation"):
                select(entries, damaged, bw)

    def test_records_summary_and_disjoint_ids(self) -> None:
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["component"], "consensus")
        self.assertEqual(rec["summary"]["fde_count"], 5)
        self.assertEqual(rec["summary"]["total_bytes"], 3426)
        self.assertEqual(rec["summary"]["equal_non_relocation_bytes"], 3190)
        self.assertEqual(rec["summary"]["relocation_qualified_count"], 5)
        for w in rec["windows"]:
            self.assertTrue(w["id"].startswith("node115-fp-i3926-consensus-"))
            self.assertTrue(w["relocation_qualified"])
            self.assertGreaterEqual(len(w["callers"]), 1)


if __name__ == "__main__":
    unittest.main()
