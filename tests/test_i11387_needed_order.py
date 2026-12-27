"""RE-002-i11387-needed-order: the order of the shared libraries of node #115 (Part of #11387)."""
import hashlib, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11387-needed-order"


class NeededOrder(unittest.TestCase):
    def test_check(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "check.py")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("#115: libstdc++.so.6 libssl.so.3 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libc.so.6 ld-linux-x86-64.so.2", r.stdout)
        self.assertEqual(r.stdout.count("order of #115=True"), 4)

    def test_hl_node_names_tls_first(self):
        code = [l for l in (ROOT / "src/hl-node/src/lib.rs").read_text().splitlines() if l and not l.startswith(("//", "#"))]
        self.assertEqual(code[0], "extern crate native_tls as _;")

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11387-needed-order/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'check.log', 'check.py', 'probe.log', 'probe.sh'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
