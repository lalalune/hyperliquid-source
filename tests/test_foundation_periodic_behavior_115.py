"""RE-001 #3906 controls for the monitor and nested wait, Linux x86-64 #115."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = (Path(__file__).resolve().parents[1] / "research/work-items" /
          "RE-001-node115-foundation-periodic-monitor/behavior")
proof = runpy.run_path(str(PACKET / "verify.py"))
Monitor = proof["Monitor"]


class PeriodicBehavior(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof["load_image"]()
        cls.bodies, cls.sites = proof["inspect"](cls.image)
        cls.native = (PACKET / "native.log").read_text()

    def test_committed_traces(self):
        got = proof["capture"](self.image, self.sites)
        proof["compare_native"](got["traces"], self.native)
        record = dict(target_sha256=proof["SHA256"], bodies=self.bodies, **got)
        self.assertEqual(json.loads((PACKET / "records.json").read_bytes()),
                         json.loads(json.dumps(record, sort_keys=True)))
        with self.assertRaisesRegex(ValueError, "native event trace"):
            proof["compare_native"](got["traces"], self.native.replace("poll,drop", "drop,poll", 1))

    def test_delay_and_pending_state(self):
        monitor = Monitor(self.image, self.sites, {0x15D5BB5: 0x72})
        mutated = monitor.exercise("P")
        self.assertIn("wait300", mutated["trace"])
        with self.assertRaisesRegex(ValueError, "pending"):
            Monitor(self.image, self.sites, {0x15D5C28: 2}).exercise("P")
        with self.assertRaisesRegex(ValueError, "poisoned"):
            Monitor(self.image, self.sites, {0x15D5CA5: 3}).exercise("S")

    def test_ownership(self):
        # Inverting JNE incorrectly calls the slow path on a shared reference.
        with self.assertRaisesRegex(ValueError, "last strong"):
            Monitor(self.image, self.sites, {0x15D5B8C: 0x74}).exercise("P", counts=(2, 1, 1))
        for imm in (0x15E04BA, 0x15E04C3, 0x15E04CC):
            with self.subTest(imm=imm):
                monitor = Monitor(self.image, self.sites, {imm: 2})
                self.assertNotIn("drop", monitor.exercise("P")["trace"])

    def test_error_cleanup_and_shared_landing(self):
        # Redirect the failed-expect edge to the spawn-call unwind pad.
        sites = [dict(r, landing=0x15D5C9C) if r["landing"] == 0x15D5C89 else r
                 for r in self.sites]
        with self.assertRaisesRegex(ValueError, "spawn failure ownership"):
            proof["capture"](self.image, sites)
        # The actual thread slow path and packet slow path share that pad.
        m = Monitor(self.image, self.sites)
        self.assertEqual(m.exercise("P", fault="thread")["releases"], ["detach", "thread"])
        self.assertEqual(m.exercise("P", fault="packet")["releases"],
                         ["detach", "thread", "packet"])
