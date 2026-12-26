"""Compare the two compiled fragments with the pinned ELF, without rustc."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-i3929-task-stage-bindings")


def checker(name):
    spec = importlib.util.spec_from_file_location("task_" + name, PACKET / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


stage, poll = checker("stage"), checker("poll")


class TaskStageBindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = stage.load_target()
        cls.doc = json.loads((PACKET / "stage.json").read_bytes())

    def test_caller_and_pads(self):
        self.assertEqual(stage.anchors(self.im), self.doc["resume_slot"])
        f = self.im.frame(stage.STAGE)
        self.assertEqual([list(s) for s in f["sites"]], self.doc["sites"])
        self.assertEqual(f["lsda"].hex(), self.doc["lsda"])
        self.assertEqual(f["cfa"].hex(), self.doc["target_cfa"])
        self.assertEqual(bytes.fromhex(self.doc["source_cfa"]), f["cfa"] + bytes(4))
        self.assertEqual(stage.digest(stage.SOURCE.read_bytes()), self.doc["rust"])

    def test_relocation_destinations(self):
        for rec in self.doc["records"]:
            start = rec["start"]
            self.assertEqual(self.im.fdes[start]["end"], rec["end"])
            raw = bytes.fromhex(rec["raw"])
            dst = self.im.body(start, rec["end"] - start)
            fields = rec["relocations"]
            self.assertEqual(stage.place(raw, start, fields), dst)
            if start == stage.STAGE:
                self.assertEqual((PACKET / "stage-placed.bin").read_bytes(), dst)
            for n in range(len(fields)):
                changed = [dict(x) for x in fields]
                changed[n]["destination"] += 1
                self.assertNotEqual(stage.place(raw, start, changed), dst)

    def test_poll(self):
        poll.check_table(self.im)
        raw = (PACKET / "poll-raw.bin").read_bytes()
        self.assertEqual(raw, b"\xe9" + bytes(4))
        dst = self.im.body(poll.VA, 5)
        self.assertEqual(poll.place(raw, poll.DEST), dst)
        self.assertEqual((PACKET / "poll-placed.bin").read_bytes(), dst)
        self.assertNotEqual(poll.place(raw, poll.DROP), dst)
