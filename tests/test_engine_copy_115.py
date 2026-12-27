"""MIT. RE-006-node115-engine-copy: the second perpetual placement family.

Runs the copy entries 0x5900070 and 0x58e0fa0 of node #115 through
tools/x86_115.py on a few committed sequences and compares every line with
src/exchange/tests/data/whole_call_115.tsv, which the Rust test
src/exchange/tests/whole_call_115.rs also consumes."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-engine-copy"
BINARY = ROOT / "artifacts/node/115/hl-node"


class EngineCopyPacket(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-engine-copy/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../src/exchange/tests/data/whole_call_115.tsv', '../../../tests/test_engine_copy_115.py', 'README.md', 'copy_replay.log', 'copy_replay.py', 'pairs.log', 'pairs.py', 'records.json'])
        rows = [r.split(None, 1) for r in (PKT / "MANIFEST.sha256").read_text().splitlines() if r.strip()]
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).resolve().read_bytes()).hexdigest(), digest, rel)
        log = (PKT / "copy_replay.log").read_text()
        self.assertIn("sequences 85 same 85 operations 790 lines 10447", log)
        self.assertIn("originals executed []", log)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class EngineCopyReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PKT))
        import copy_replay

        cls.c = copy_replay
        cls.image = copy_replay.x.load_image()
        cls.cases = {c[0]: c for c in copy_replay.scenarios.all_scenarios()}
        blocks = copy_replay.blocks(copy_replay.v.VECTORS.read_text().splitlines())
        cls.want = {b[0].split()[1]: b for b in blocks}

    def lines(self, name, kind=None, patches=None):
        _, lines, _ = self.c.v.run(self.image, self.cases[name], patches, kind=kind or self.c.Copy)
        return lines

    def test_copy_prints_the_committed_lines(self):
        for name in ("self_trade", "cancel", "alo", "reduce_only_trimmed"):
            self.assertEqual(self.lines(name), self.want[name], name)

    def test_skipped_bytes_are_never_read(self):
        class Probe(self.c.Copy):
            def build(probe, *a, **k):
                super().build(*a, **k)
                # The original offset of the one-asset DEX entry; the copy must not use it.
                probe.memory.read(probe.S + 0x7c8, 8)

        with self.assertRaises(Exception) as caught:
            self.lines("self_trade", Probe)
        self.assertIn("skipped exchange bytes", str(caught.exception))

    def test_controls(self):
        class Unshifted(self.c.Copy):
            SHIFT = 0

        try:
            unshifted = self.lines("self_trade", Unshifted)
        except Exception:
            unshifted = None
        self.assertNotEqual(unshifted, self.want["self_trade"])
        jump = self.c.COPY_STEP + (0x5911EA4 - 0x5911DD0)
        self.assertNotEqual(self.lines("self_trade", patches=self.c.v.inverted(self.image, jump)), self.want["self_trade"])
        self.assertEqual(
            self.lines("self_trade", patches=self.c.v.inverted(self.image, 0x5911EA4)), self.want["self_trade"]
        )


if __name__ == "__main__":
    unittest.main()
