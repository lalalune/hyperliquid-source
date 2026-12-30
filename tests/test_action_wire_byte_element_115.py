"""RE-005-i3912-byte-element-4e11020: the byte-sequence reader of Action, its destinations, switch table and controls."""
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-005-i3912-byte-element-4e11020"


def module(name):
    spec = importlib.util.spec_from_file_location("byte_element_" + name, P / f"{name}.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class ByteElement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = module("compare")
        cls.node = cls.m.Node()
        cls.record, = json.loads((P / "records.json").read_text())["records"]
        cls.body = (P / "body.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-byte-element-4e11020/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'build.sh', 'collect.sh', 'compare.py', 'crates.py', 'offline.log', 'placed.bin', 'reader.rs', 'records.json', 'register.py', 'table.bin', 'tagged.rs'])
        lines = [line.split("  ", 1) for line in (P / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual({name for _, name in lines}, {p.name for p in P.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"})
        for digest, name in lines:
            self.assertEqual(sha256((P / name).read_bytes()).hexdigest(), digest, name)

    def test_whole_function(self):
        numbers, placed = self.m.verify(self.node, self.record, self.body)
        self.assertEqual(numbers["fixed"], numbers["fixed_equal"])
        self.assertEqual(numbers["fixed"], 11018 - 4 * len(self.record["relocations"]))
        self.assertEqual(placed, (P / "placed.bin").read_bytes())
        self.assertEqual(placed, self.node.read(self.m.START, 11018))

    def test_switch_table(self):
        address, = [r["address"] for r in self.record["referents"].values() if "arms" in r]
        self.assertEqual(address, 0x915E14)
        self.assertEqual(self.m.table_bytes(self.record, address), (P / "table.bin").read_bytes())
        self.assertEqual((P / "table.bin").read_bytes(), self.node.read(address, 368))

    def test_arms_agree_with_the_two_sister_readers(self):
        self.assertEqual(len(self.m.sisters(self.node, self.record)), 92)
        bad = copy.deepcopy(self.record)
        arms, = [r["arms"] for r in bad["referents"].values() if "arms" in r]
        arms[27], arms[79] = arms[79], arms[27]
        with self.assertRaises(ValueError):
            self.m.sisters(self.node, bad)

    def test_every_control_is_refused(self):
        self.assertGreater(self.m.controls(self.node, self.record, self.body), 10000)

    def test_the_library_sources_are_the_published_ones(self):
        module("crates").check()

    def test_registry_rows(self):
        self.assertEqual(module("register").check(), None)


if __name__ == "__main__":
    unittest.main()
