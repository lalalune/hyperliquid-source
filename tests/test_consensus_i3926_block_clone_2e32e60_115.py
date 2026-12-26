import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-008-i3926-consensus-block-clone-2e32e60"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


class ConsensusBlockCloneExact2e32e60Test(unittest.TestCase):
    def test_manifest_and_rules_no_unsafe(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip("*") for ln in lines}, {'README.md', 'offline.log', 'rebuilt.bin', 'records.json', 'source/node.rs', 'source/rules.rs', 'verify.py'})
        for ln in lines:
            digest, name = ln.split(None, 1)
            p = PACKET / name.strip()
            self.assertTrue(p.is_file(), f"Missing manifest file: {name}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, name)

        rules_txt = (PACKET / "source" / "rules.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", rules_txt)
        self.assertNotIn("unsafe ", rules_txt)

    def test_verify_zero_diff_and_controls(self) -> None:
        run = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(
            "0x2e32e60 consensus Block clone: 1133 bytes, 1069 raw-equal, "
            "0 bytes differ outside relocation fields in 0 runs, "
            "16/16 relocations reach the expected #115 destination",
            run.stdout,
        )
        self.assertIn("1069 corruption controls passed", run.stdout)
        self.assertIn("RESULT equal outside relocations", run.stdout)

    def test_staged_byte_progress_exact_match_and_zero_overlaps(self) -> None:
        rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        s_v, e_v = int(rec["start"]), int(rec["end"])
        self.assertEqual(s_v, 0x2E32E60)
        self.assertEqual(e_v, 0x2E32E60 + 1133)
        self.assertEqual(rec["relocations"], 16)
        self.assertTrue(rec["comparison"]["equal_outside_relocations"])
        self.assertEqual(rec["comparison"]["differing_bytes"], 0)

        bw = byte_progress.load_registry(ROOT)
        bw.pop("shards", None)
        for w in bw["windows"]:
            if w.get("target") != "node115":
                continue
            if w.get("id") == "node115-re008-block-clone-2e32e60":
                continue
            cs = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            ce = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            if (cs, ce) == (s_v, e_v):
                continue
            if s_v < ce and cs < e_v:
                self.fail(f"Window 0x{s_v:x}..0x{e_v:x} overlaps {w.get('id')} (0x{cs:x}..0x{ce:x})")

        staged = {
            "schema_version": 1,
            "targets": {"node115": bw["targets"]["node115"]},
            "evidence_sha256": {
                "research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/README.md":
                    hashlib.sha256((PACKET / "README.md").read_bytes()).hexdigest(),
                "research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/rebuilt.bin":
                    hashlib.sha256((PACKET / "rebuilt.bin").read_bytes()).hexdigest(),
                "research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/records.json":
                    hashlib.sha256((PACKET / "records.json").read_bytes()).hexdigest(),
            },
            "windows": [{
                "id": "node115-re008-block-clone-2e32e60",
                "label": "Consensus Block clone (0x2e32e60): derived Clone of 304-byte Block with 12-byte align-4 Time before Parent; 0 diffs outside 16 relocations",
                "component": "consensus",
                "target": "node115",
                "start": s_v,
                "end": e_v,
                "source": {
                    "path": "research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/rebuilt.bin",
                    "encoding": "binary",
                    "offset": 0,
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Full node #115 .text FDE body and whole rustc 1.95.0 STT_FUNC from a ThinLTO save-temps object",
                "evidence": "research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/README.md",
                "relocations": {
                    "path": "research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/records.json",
                    "pointer": ["records", 0, "relocations"],
                },
                "target_body_sha256": rec["target_body_sha256"],
            }],
        }
        work_dir = ROOT / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=work_dir, prefix="consensus_2e32e60_staged_", suffix=".json",
                mode="w", encoding="utf-8", delete=False,
            ) as fh:
                json.dump(staged, fh)
                tmp_path = Path(fh.name)
            rel_tmp = tmp_path.relative_to(ROOT).as_posix()
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink()

        cons = cov["components"]["consensus"]
        self.assertEqual(cons["windows"], 1)
        self.assertEqual(cons["bytes"], 1133)
        self.assertEqual(cons["raw_equal_bytes"], 1069)
        self.assertEqual(cons["relocation_qualified_windows"], 1)


if __name__ == "__main__":
    unittest.main()
