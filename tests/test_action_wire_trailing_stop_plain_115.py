"""RE-005-i3912-trailing-stop-plain-rustc: 0x46d4190 and 0x46d84e0 from ordinary rustc, with its destinations and controls."""
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-005-i3912-trailing-stop-plain-rustc"


class TrailingStopPlainRustc(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("trailing_stop_plain", P / "compare.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.node = cls.m.Node()
        cls.items = list(cls.m.load())
        cls.record, cls.body = cls.items[0]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-trailing-stop-plain-rustc/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'build.sh', 'compare.py', 'model.patch', 'offline.log', 'placed.bin', 'records.json'])
        lines = [line.split("  ", 1) for line in (P / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual({n for _, n in lines}, {f.name for f in P.iterdir() if f.is_file()} - {"MANIFEST.sha256"})
        for digest, name in lines:
            self.assertEqual(sha256((P / name).read_bytes()).hexdigest(), digest, name)

    def test_whole_functions(self):
        want = [dict(raw_equal=2432, fixed=2423, fixed_equal=2423), dict(raw_equal=1059, fixed=1053, fixed_equal=1053)]
        placed = b""
        for (record, body), numbers in zip(self.items, want, strict=True):
            record = copy.deepcopy(record)
            self.assertEqual(self.m.verify(self.node, record, body), numbers)
            placed += record["placed"]
            for symbol, r in record["referents"].items():
                if not ({"text", "location", "import"} & set(r)):
                    self.assertTrue(r["built_equal_outside_fields"] and r["built_frame_equal"], symbol)
        self.assertEqual(placed, (P / "placed.bin").read_bytes())

    def test_every_control_is_refused(self):
        self.assertEqual([self.m.controls(self.node, r, b) for r, b in self.items], [2537, 1114])
        self.assertEqual(self.m.negative(self.node), (2687, 1534))

    def test_every_destination_is_registered(self):
        for record, _ in self.items:
            self.assertEqual([hex(a) for a, what in self.m.registry(record) if what is None], [])

    def test_exchanged_strings_are_refused(self):
        bad = copy.deepcopy(self.record)
        rows = [r for r in bad["relocations"] if "text" in bad["referents"][r["symbol"]]]
        rows[1]["symbol"], rows[2]["symbol"] = rows[2]["symbol"], rows[1]["symbol"]
        with self.assertRaises(ValueError):
            self.m.verify(self.node, bad, self.body)

    def test_registered_windows_keep_the_old_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-action-wire.json").read_text())
        old = {0x46D4190: "RE-005-node115-m-action-wire-a/comparison.json",
               0x46D84E0: "RE-010-i3912-action-wire-relocations-wave3/comparison.json"}
        for record, _ in self.items:
            row, = [w for w in shard["windows"] if w["start"] == record["start"]]
            self.assertEqual((row["end"], row["component"]), (record["end"], "action-wire"))
            while row["source"].get("path") != str((P / "placed.bin").relative_to(ROOT)):
                row = row["prior_candidate"]
            self.assertEqual(row["source"]["body_sha256"], record["target_body_sha256"])
            self.assertEqual(row["prior_candidate"]["evidence"], "research/work-items/" + old[record["start"]])


if __name__ == "__main__":
    unittest.main()
