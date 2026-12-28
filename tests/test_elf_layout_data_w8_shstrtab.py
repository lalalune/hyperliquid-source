"""Tests for RE-002 #11364 elf-layout-data w8 .shstrtab/.comment probe-build packet."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-i11364-elf-layout-data-w8-comment-shstrtab"
PACKET = ROOT / REL
SHARD = ROOT / "research/data-windows/elf-layout-data-w8-shstrtab.json"
NODE = ROOT / "artifacts/node/115/hl-node"


def has_rustc():
    if not shutil.which("rustc"):
        return False
    res = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True, check=False)
    return res.returncode == 0 and "1.95.0" in res.stdout


class TestElfLayoutDataW8Shstrtab(unittest.TestCase):
    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-elf-layout-data-w8-comment-shstrtab/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.py', 'offline.log', 'probe.rs', 'source.bin'])
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(lines), 5)
        for line in lines:
            want, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_shard_and_pins(self):
        (w,) = json.loads(SHARD.read_text())["data_windows"]
        self.assertEqual((w["section"], w["address"], w["size"]), (".shstrtab", 0, 323))
        src = (PACKET / "source.bin").read_bytes()
        self.assertEqual(len(src), 209 + 323)
        body = src[w["source"]["offset"]:w["source"]["offset"] + w["size"]]
        self.assertEqual(hashlib.sha256(body).hexdigest(), w["source"]["body_sha256"])
        self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
        self.assertTrue(body.startswith(b"\0.interp\0") and body.endswith(b".shstrtab\0"))
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), reg["shards"])
        for name in ("source.bin", "offline.log"):
            self.assertEqual(reg["evidence_sha256"][f"{REL}/{name}"],
                             hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000 and has_rustc(),
                         "node #115 binary or rustc 1.95.0 absent")
    def test_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"{res.stdout}\n{res.stderr}")
        self.assertIn("self-test PASS", res.stdout)


if __name__ == "__main__":
    unittest.main()
