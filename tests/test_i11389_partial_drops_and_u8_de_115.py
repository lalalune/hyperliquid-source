import hashlib
import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET = REPO_ROOT / "research/work-items/RE-002-i11389-partial-drops-and-u8-de"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "_i11389_partial_drops_u8_de_verify",
        PACKET / "verify.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    # verify.py reads the live registry rows; the RE-002-i11390-rust-*-relocations-waveN
    # dependency fills later replaced this packet's rows and kept them whole as
    # prior_candidate. Give it the rows this packet registered (the registry's own
    # evidence pins are left as they are).
    def loads(text, *args, **kwargs):
        doc = json.loads(text, *args, **kwargs)
        if isinstance(doc, dict) and "windows" in doc and "evidence_sha256" in doc:
            doc["windows"] = [unfilled(w, DEPENDENCY_WAVES) for w in doc["windows"]]
        return doc
    mod.json = types.SimpleNamespace(loads=loads, load=json.load, dumps=json.dumps)
    return mod


class TestI11389PartialDropsAndU8De115(unittest.TestCase):
    def test_manifest_digests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-partial-drops-and-u8-de/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_verify_all_and_controls(self):
        mod = _load_verifier()
        res = mod.verify_all()
        self.assertEqual(res["windows"], 4)
        self.assertEqual(res["total_bytes"], 495)
        self.assertEqual(res["raw_equal_bytes"], 420)
        self.assertEqual(res["non_relocation_bytes"], 419)
        self.assertEqual(res["relocations"], 19)
        self.assertEqual(res["bit_flip_controls"], 419)
        self.assertEqual(res["reloc_drop_controls"], 19)

    def test_prior_candidates_preserved(self):
        reg = json.loads((REPO_ROOT / "research/byte-windows.json").read_text())
        # The rows as this packet registered them, under any dependency relocation fill wave.
        by_id = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in reg["windows"]}
        for wid in [
            "node115-i3929-hse2-29e9a40",
            "node115-i3929-hse2-29e9260",
            "node115-i3929-hse2-36e0eb0",
        ]:
            self.assertIn(wid, by_id)
            self.assertIn("prior_candidate", by_id[wid])
            self.assertEqual(
                by_id[wid]["evidence"],
                "research/work-items/RE-002-i11389-partial-drops-and-u8-de/records.json",
            )
        # 0x3b6a760 already updated on origin/main; verify untouched with prior_candidate preserved
        self.assertIn("node115-i3929-hse3-3b6a760", by_id)
        self.assertIn("prior_candidate", by_id["node115-i3929-hse3-3b6a760"])


if __name__ == "__main__":
    unittest.main()
