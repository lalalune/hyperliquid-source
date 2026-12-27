import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-008-i3926-core-logic-wave1"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def load_verify_module():
    spec = importlib.util.spec_from_file_location("cons_w1_verify", PACKET_DIR / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ConsensusCoreLogicWave1Test(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3926-core-logic-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'consensus_harness/Cargo.lock', 'consensus_harness/Cargo.toml', 'consensus_harness/base_stub/Cargo.toml', 'consensus_harness/base_stub/src/lib.rs', 'consensus_harness/l1_stub/Cargo.toml', 'consensus_harness/l1_stub/src/lib.rs', 'consensus_harness/main_stub/Cargo.toml', 'consensus_harness/main_stub/src/main.rs', 'records.json', 'verify.py'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 12)
        for ln in lines:
            digest, fname = ln.split(None, 1)
            p = PACKET_DIR / fname.strip()
            self.assertTrue(p.is_file(), f"Missing manifest file: {fname}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"Digest mismatch for {fname}")

        for rel in ("base_stub/src/lib.rs", "l1_stub/src/lib.rs", "main_stub/src/main.rs"):
            rs_text = (PACKET_DIR / "consensus_harness" / rel).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", rs_text)
            self.assertNotIn("unsafe ", rs_text)

    def test_verify_self_test_and_negative_controls(self) -> None:
        mod = load_verify_module()
        res = mod.verify_stored(rebuild=False)
        self.assertEqual(res["window_count"], 20)
        self.assertEqual(res["total_bytes"], 1863)
        self.assertEqual(res["raw_equal_bytes"], 1549)
        self.assertEqual(res["total_relocations"], 82)
        self.assertEqual(len(res["negative_controls"]), 6)
        self.assertTrue(all(res["negative_controls"].values()))

    def test_staged_byte_progress_coverage_zero_overlaps(self) -> None:
        summary = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bw = byte_progress.load_registry(ROOT)
        bw.pop("shards", None)

        existing_spans = []
        for w in bw["windows"]:
            if w.get("target") != "node115":
                continue
            if w.get("id", "").startswith("node115-fp-i3926-consensus-w1-"):
                continue
            if "RE-008-i3926-core-logic-wave1" in str(w.get("evidence", "")):
                continue
            s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            existing_spans.append((s, e, w.get("id", "")))

        added_windows = []
        for idx, rec in enumerate(summary["records"]):
            s, e = int(rec["start"]), int(rec["end"])
            for cs, ce, cid in existing_spans:
                if (cs, ce) == (s, e):
                    continue
                if s < ce and cs < e:
                    self.fail(f"New window 0x{s:x}..0x{e:x} overlaps existing {cid} (0x{cs:x}..0x{ce:x})")
            added_windows.append({
                "id": rec["id"],
                "label": rec["label"],
                "component": "consensus",
                "target": "node115",
                "start": s,
                "end": e,
                "target_body_sha256": rec["target_body_sha256"],
                "source": rec["source"],
                "source_kind": rec["source_kind"],
                "boundary_basis": rec["boundary_basis"],
                "evidence": rec["evidence"],
                "relocations": {
                    "path": "research/work-items/RE-008-i3926-core-logic-wave1/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            })

        self.assertEqual(len(added_windows), 20)
        staged = {
            "schema_version": 1,
            "targets": {"node115": bw["targets"]["node115"]},
            "evidence_sha256": {
                "research/work-items/RE-008-i3926-core-logic-wave1/bodies.bin":
                    hashlib.sha256((PACKET_DIR / "bodies.bin").read_bytes()).hexdigest(),
                "research/work-items/RE-008-i3926-core-logic-wave1/records.json":
                    hashlib.sha256((PACKET_DIR / "records.json").read_bytes()).hexdigest(),
            },
            "windows": added_windows,
        }

        work_dir = ROOT / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        with tempfile.NamedTemporaryFile(
            dir=work_dir, prefix="cons_w1_staged_", suffix=".json", mode="w", encoding="utf-8", delete=False
        ) as tf:
            json.dump(staged, tf)
            tmp_path = Path(tf.name)
        try:
            rel_tmp = tmp_path.relative_to(ROOT).as_posix()
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)
            cons_cov = cov["components"]["consensus"]
            self.assertEqual(cons_cov["windows"], 20)
            self.assertEqual(cons_cov["bytes"], 1863)
            self.assertEqual(cons_cov["relocation_qualified_windows"], 20)
            self.assertEqual(cons_cov["raw_equal_bytes"], 1549)
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
