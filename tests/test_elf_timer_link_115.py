import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-timer-link"
spec = importlib.util.spec_from_file_location("timer_link", PACKET / "replay.py")
timer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(timer)


class TimerLinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_bytes())
        cls.image = (PACKET / "linked.bin").read_bytes()
        cls.objects = json.loads((timer.SOURCE / "records.json").read_bytes())["objects"]
        cls.bundle = (timer.SOURCE / "bodies.bin").read_bytes()

    def test_six_exact_matches(self):
        self.assertEqual(timer.replay(), (self.records, self.image))
        self.assertEqual(len(self.image), 5388)
        self.assertEqual([r["start"] for r in self.records["records"]],
                         [0x15d5cb0, 0x15ebbe0, 0x2a90a50, 0x2c7f360, 0x2d4f8b0, 0x5a2f760])

    def test_all_relocation_substitutions(self):
        count = 0
        for row in self.records["records"]:
            obj = self.objects[row["mode"]]
            n = row["size"]
            body = self.bundle[obj["offset"]:obj["offset"]+n]
            expected = self.image[row["offset"]:row["offset"]+n]
            self.assertEqual(timer.link(body, row["start"], row["fields"]), expected)
            for i in range(len(row["fields"])):
                fields = copy.deepcopy(row["fields"])
                fields[i][2] += 8
                self.assertNotEqual(timer.link(body, row["start"], fields), expected)
                count += 1
            with self.assertRaisesRegex(ValueError, "invalid relocation"):
                timer.link(body, row["start"], row["fields"] * 2)
        self.assertEqual(count, 150)

    def test_every_switch_entry_and_fde_boundary(self):
        data = (timer.ROOT / "artifacts/node/115/hl-node").read_bytes()
        for row in self.records["records"]:
            obj = self.objects[row["mode"]]
            table, start = row["table"], row["start"]
            size = len(obj["jump_rela"]) * 4
            words = timer.array("i", data[table:table+size])
            fdes = {start: {"end": start + row["size"]}}
            self.assertEqual(list(timer.switches(words, table, obj, fdes)), [(start, table)])
            for i in range(len(words)):
                words[i] += 1
                self.assertFalse(list(timer.switches(words, table, obj, fdes)))
                words[i] -= 1
            fdes[start]["end"] -= 1
            self.assertFalse(list(timer.switches(words, table, obj, fdes)))
