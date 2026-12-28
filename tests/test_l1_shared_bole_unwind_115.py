"""RE-001 #3914. Replay four object frames against #115."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-bole-unwind"


class BoleUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "verify.py"))
        cls.layout = cls.v["REG"]["Layout"](cls.v["UC"].load_target())
        cls.rows = json.loads((PACKET / "records.json").read_bytes())

    def test_records_and_registry(self):
        out = self.v["outputs"](self.rows, self.layout)
        for path, data in out.items():
            self.assertEqual(data, path.read_bytes())
        self.assertEqual(len(out[PACKET / "data.bin"]), 816)
        registry = json.loads((ROOT / "research/data-windows.json").read_bytes())
        shard = self.v["SHARD"].relative_to(ROOT).as_posix()
        self.assertEqual(registry["shards"].count(shard), 1)

    def test_frame_and_exception_corruption(self):
        for index, key, pos in [(0, "fde", 22), (3, "fde", -1), (1, "lsda", 6)]:
            row = deepcopy(self.rows[index])
            blob = bytearray.fromhex(row["source"][key])
            blob[pos] ^= 1
            row["source"][key] = blob.hex()
            with self.subTest(pc=row["pc"], key=key), self.assertRaises(ValueError):
                self.v["render"](row, self.layout)
        row = deepcopy(self.rows[2])
        row["source"]["fde_relocations"][0][1] = 1
        with self.assertRaisesRegex(ValueError, "unexpected FDE relocations"):
            self.v["render"](row, self.layout)

    def test_simulation_without_padding_adjustment(self):
        import lzma

        packet = PACKET.parent / "RE-002-i11364-unwind-sweep-l1-bole-3914"
        replay = runpy.run_path(str(packet / "replay.py"))
        obj = json.loads(lzma.decompress(replay["ARCHIVE"].read_bytes()))
        target = self.layout.target
        src = obj["source"]
        self.assertEqual(len(bytes.fromhex(src["fde"])), 84)
        self.assertEqual(len(bytes.fromhex(self.rows[-1]["source"]["fde"])), 88)
        result = replay["check_frames"](target, src)
        self.assertEqual(result, (packet / "results.tsv").read_text())
        wrong = deepcopy(src)
        wrong["fde"] = self.rows[-1]["source"]["fde"]
        with self.assertRaisesRegex(ValueError, "record hash"):
            replay["check_frames"](target, wrong)
        nd = replay["R"]["N"].Node(replay["R"]["E"].Image())
        fields = replay["check_fields"](obj, nd, target)
        self.assertEqual(fields, (packet / "simulation.tsv").read_text())
        for off in (1481, 3674, 3711, 3758, 4574):
            bad = deepcopy(obj)
            loc, = [desc for pos, _, _, desc in bad["fields"] if pos == off]
            location = bytearray.fromhex(loc[1])
            location[16] ^= 1
            loc[1] = location.hex()
            with self.subTest(offset=off), self.assertRaisesRegex(ValueError, "data content"):
                replay["check_fields"](bad, nd, target)
