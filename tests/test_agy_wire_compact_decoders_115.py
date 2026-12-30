"""Pure-stdlib verification tests for RE-010-node115-agy-wire-compact-decoders."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agy-wire-compact-decoders"
SHARD = ROOT / "research/byte-windows/agy-wire-compact-decoders.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class TestAgyWireCompactDecoders115(unittest.TestCase):
    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_and_negative_controls(self):
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PASS: 2 functions, 2335 bytes", res.stdout)
        self.assertIn("2223/2223 fixed-equal outside 28 relocations", res.stdout)
        self.assertIn("controls: 2223 fixed-byte flips, 28 reloc-drop, 4 shift-window", res.stdout)

    def test_manifest_and_offline_lockfile(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agy-wire-compact-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/app/Cargo.toml', 'probe/app/src/main.rs', 'probe/dec_msig/Cargo.toml', 'probe/dec_msig/src/lib.rs', 'probe/dec_order/Cargo.toml', 'probe/dec_order/src/lib.rs', 'probe/support/Cargo.toml', 'probe/support/src/lib.rs', 'records.json', 'verify.py'])
        res = subprocess.run(
            ["sha256sum", "-c", "--quiet", "MANIFEST.sha256"],
            cwd=PACKET,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        lock_txt = (PACKET / "probe/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_txt)

    def test_shard_load_coverage_and_registry_pins(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        shard_rel = "research/byte-windows/agy-wire-compact-decoders.json"
        self.assertIn(shard_rel, reg["shards"])
        ev = reg.get("evidence_sha256", {})
        for rel in [
            shard_rel,
            "research/work-items/RE-010-node115-agy-wire-compact-decoders/bodies.bin",
            "research/work-items/RE-010-node115-agy-wire-compact-decoders/records.json",
        ]:
            self.assertEqual(ev.get(rel), hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())

        if TARGET.is_file() and TARGET.stat().st_size > 1 << 20:
            sys.path.insert(0, str(ROOT / "tools"))
            import byte_progress  # noqa: E402

            work_dir = ROOT / "work"
            work_dir.mkdir(exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=work_dir, suffix=".json", mode="w", delete=False) as tf:
                mini = {
                    "schema_version": 1,
                    "reviewed_on": reg.get("reviewed_on", "2026-12-24"),
                    "scope": reg.get("scope", "node115"),
                    "targets": reg["targets"],
                    "evidence_sha256": {
                        k: hashlib.sha256((ROOT / k).read_bytes()).hexdigest()
                        for k in sorted(
                            {
                                shard_rel,
                                "research/work-items/RE-010-node115-agy-wire-compact-decoders/bodies.bin",
                                "research/work-items/RE-010-node115-agy-wire-compact-decoders/records.json",
                            }
                            | {w["evidence"] for w in json.loads(SHARD.read_text())["windows"]}
                            | {w["source"]["path"] for w in json.loads(SHARD.read_text())["windows"]}
                            | {w["relocations"]["path"] for w in json.loads(SHARD.read_text())["windows"] if w.get("relocations")}
                        )
                    },
                    "windows": [],
                    "shards": [shard_rel],
                }
                json.dump(mini, tf)
                tmp_rel = Path(tf.name).relative_to(ROOT).as_posix()
            try:
                comps = json.loads((ROOT / "research/components.json").read_text())["components"]
                cov = byte_progress.load_coverage(ROOT, tmp_rel, comps)
                self.assertEqual(len(cov["windows"]), 2)
                for row in cov["windows"]:
                    self.assertTrue(row["relocation_qualified"], row["id"])
                    self.assertEqual(row["equal_non_relocation_bytes"], row["non_relocation_bytes"])
                self.assertEqual(sum(r["bytes"] for r in cov["windows"]), 2335)
                self.assertGreaterEqual(sum(r["raw_equal_bytes"] for r in cov["windows"]), 2230)
                self.assertGreaterEqual(sum(r["equal_non_relocation_bytes"] for r in cov["windows"]), 2223)
            finally:
                (ROOT / tmp_rel).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
