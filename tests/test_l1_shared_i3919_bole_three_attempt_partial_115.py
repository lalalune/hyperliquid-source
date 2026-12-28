"""RE-001 (issue 3919) node 115 BOLE three-attempt reserve change 0x5491190, partial packet: recheck the facts."""
import hashlib
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3919-bole-three-attempt-5491190-partial"
spec = importlib.util.spec_from_file_location("bole_three_attempt_partial", PACKET / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class BoleThreeAttemptPartial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = compare.NODE.read_bytes()
        cls.ins = compare.decode(cls.node, *compare.TARGET)
        cls.log = (PACKET / "offline.log").read_text()
        cls.readme = (PACKET / "README.md").read_text()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3919-bole-three-attempt-5491190-partial/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compare.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/l1/Cargo.toml', 'probe/l1/src/bole/mod.rs', 'probe/l1/src/bole/user_state.rs', 'probe/l1/src/lib.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_node_facts(self):
        self.assertEqual(len(self.ins), 874)
        self.assertEqual(self.ins[-1].address + self.ins[-1].size, 0x5492434)
        self.assertIn("l1/src/bole/user_state.rs:239:44", compare.locations(self.node, self.ins))
        self.assertEqual(compare.constants(self.node, self.ins)[:3], [0.99, 0.9, 1.01])
        self.assertEqual(compare.callers(self.node, 0x5491190), ["0x55a0025", "0x55a0245"])
        self.assertFalse(compare.returns_pointer(self.ins))
        calls = compare.node_calls(self.node, self.ins)
        for callee in ("got:0x369a210", "0x548f430", "0x35bf460", "0x4556410", "got:0x36a0040", "0x522eeb0",
                       "0x4dc8a10", "0x4da7270", "0x5a0b6e0", "got:0x36945b0", "got:0x36a0200", "got:0x3bf4fa0"):
            self.assertIn(callee, calls)
        self.assertLess(calls.index("0x5a0b6e0"), calls.index("got:0x36945b0"))
        self.assertLess(calls.index("got:0x36945b0"), calls.index("got:0x36a0200"))

    def test_readme_numbers_come_from_log(self):
        m = re.search(r"^probe simulate (\d+) B \d+ ins \| equal normalized ins (\d+) of (\d+) \| mnemonic ratio ([0-9.]+)",
                      self.log, re.M)
        self.assertIsNotNone(m)
        size, same, total, ratio = m.groups()
        self.assertNotEqual(size, "4772", "a same-length probe would need a candidate window")
        self.assertIn(f"| 0x5491190 | 4772 | {size} | {same} of {total} | {ratio} |", self.readme)
        shape = re.search(r"^probe shape: equal in order (\d+) of (\d+) \| shape ratio ([0-9.]+) \| equal as multiset (\d+) of",
                          self.log, re.M)
        self.assertIsNotNone(shape)
        order, total2, sratio, multi = shape.groups()
        self.assertIn(f"| 0x5491190 | {order} of {total2} | {sratio} | {multi} of {total2} |", self.readme)
        self.assertIn("no window is registered", self.readme)
        self.assertIn("PARTIAL", self.readme)


if __name__ == "__main__":
    unittest.main()
