"""RE-001 (issue 3913) node 115 BOLE single capped reserve change 0x548ebd0, partial packet: recheck the facts."""
import hashlib
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-l1-shared-bole-capped-change-548ebd0-partial"
spec = importlib.util.spec_from_file_location("bole_capped_change_partial", PACKET / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class BoleCappedChangePartial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = compare.NODE.read_bytes()
        cls.ins = compare.decode(cls.node, *compare.TARGET)
        cls.log = (PACKET / "offline.log").read_text()
        cls.readme = (PACKET / "README.md").read_text()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-l1-shared-bole-capped-change-548ebd0-partial/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compare.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/l1/Cargo.toml', 'probe/l1/src/bole/mod.rs', 'probe/l1/src/bole/user_state.rs', 'probe/l1/src/lib.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_node_facts(self):
        self.assertEqual(len(self.ins), 416)
        self.assertEqual(self.ins[-1].address + self.ins[-1].size, 0x548f424)
        locs = compare.locations(self.node, self.ins)
        self.assertIn("l1/src/bole/user_state.rs:239:44", locs)
        self.assertIn("l1/src/qtys/mod.rs:835:1", locs)
        self.assertEqual(compare.callers(self.node, 0x548ebd0), ["0x5490b88", "0x5492a02"])
        self.assertFalse(compare.returns_pointer(self.ins))
        calls = compare.node_calls(self.node, self.ins)
        order = ["0x35bf460", "0x4556410", "got:0x36a0040", "0x522eeb0", "0x5853850", "0x4dc8a10", "0x4da7270",
                 "0x5a0b300", "got:0x369ff10", "0x5494720", "got:0x36939f0", "got:0x36945b0", "0x5636db0"]
        self.assertEqual([c for c in calls if c in order][:len(order)], order)
        text = " ".join(i.mnemonic + " " + i.op_str for i in self.ins)
        self.assertIn("0x5666e940f000", text)
        self.assertIn("0x51dac207a000", text)

    def test_readme_numbers_come_from_log(self):
        m = re.search(r"^probe apply (\d+) B \d+ ins \| equal normalized ins (\d+) of (\d+) \| mnemonic ratio ([0-9.]+)",
                      self.log, re.M)
        self.assertIsNotNone(m)
        size, same, total, ratio = m.groups()
        self.assertNotEqual(size, "2132", "a same-length probe would need a candidate window")
        self.assertIn(f"| 0x548ebd0 | 2132 | {size} | {same} of {total} | {ratio} |", self.readme)
        self.assertIn("no window is registered", self.readme)
        self.assertIn("PARTIAL", self.readme)
        self.assertIn("variant 5 (request moved in by value and destructured with let Req { .. } = req): 2010 B", self.log)


if __name__ == "__main__":
    unittest.main()
