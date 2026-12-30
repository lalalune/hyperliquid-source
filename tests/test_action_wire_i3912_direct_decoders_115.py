import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-i3912-direct-action-decoders"


class ActionWireDirectDecoders115Test(unittest.TestCase):
    def test_manifest_sha256_and_zero_registry_deps(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-direct-action-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'comparison.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/readers/Cargo.toml', 'harness/readers/src/lib.rs', 'harness/src/bin/direct_all.rs', 'offline.log', 'rebuild.py'])
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 9)
        lock = (PKT / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+https://", lock)

    def test_replay_rule_h_and_registration(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "rebuild.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: 82 Rule-H-strict #115 FDEs (54,702 B", proc.stdout)
        # 0x485a190 has moved to the assets shard (RE-004-i3912-perp-asset-rows-drop).
        rows = [w for name in ("fp-action-wire", "fp-assets")
                for w in json.loads((ROOT / f"research/byte-windows/{name}.json").read_text())["windows"]]
        def _is_ours(w: dict) -> bool:
            cur = w
            while isinstance(cur, dict):
                if cur["source"]["path"].startswith("research/work-items/RE-010-i3912-direct-action-decoders/"):
                    return True
                cur = cur.get("prior_candidate")
            return False
        ours = [w for w in rows if _is_ours(w)]
        self.assertGreaterEqual(len(ours), 75)
        self.assertGreaterEqual(sum(w["end"] - w["start"] for w in ours), 50000)


if __name__ == "__main__":
    unittest.main()
