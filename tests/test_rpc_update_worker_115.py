"""Target-grounded checks of the RPC update worker and its Tokio receive helper."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-rpc-update-worker"
POLL = runpy.run_path(str(PACKET / "poll.py"))


class RpcUpdates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = POLL["elf"].load_target()
        cls.bin = (PACKET / "poll.bin").read_bytes()
        cls.row, = json.loads((PACKET / "records.json").read_bytes())["records"]
        cls.fields = cls.row["relocations"]
        cls.native = cls.node.body(POLL["START"], 501)

    def test_rebuild_and_all_schedules(self):
        subprocess.run([sys.executable, "-B", PACKET / "replay.py"], cwd=ROOT, check=True)

    def test_one_dependency_window(self):
        from byte_progress import load_registry
        r = self.row
        data = load_registry(ROOT)
        w, = [w for w in data["windows"] if w["target"] == "node115" and
              w["start"] < r["end"] and r["start"] < w["end"]]
        self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
        self.assertEqual((w["start"], w["end"]), (POLL["START"], POLL["END"]))
        self.assertEqual(w["source"]["body_sha256"], POLL["digest"](self.bin))
        self.assertEqual(w["target_body_sha256"], POLL["digest"](self.native))
        self.assertEqual(w["relocations"], dict(path=w["evidence"], pointer=["records", 0, "relocations"]))
        for path in (w["source"]["path"], w["evidence"]):
            self.assertEqual(data["evidence_sha256"][path], POLL["digest"]((ROOT / path).read_bytes()))

    def test_body_and_relocation_controls(self):
        POLL["validate_target"](self.node)
        place = POLL["place"]
        self.assertEqual(place(self.bin, self.fields), self.native)
        for altered in (self.bin[:-1], self.bin + b"\0"):
            with self.assertRaises(ValueError):
                place(altered, self.fields)
        for byte in range(len(self.bin)):
            bad = bytearray(self.bin)
            bad[byte] ^= 1
            try:
                placed = place(bad, self.fields)
            except ValueError:
                continue
            self.assertNotEqual(placed, self.native, byte)
        for i in range(len(self.fields)):
            for field in ("kind", "offset", "destination", "width", "addend"):
                changed = deepcopy(self.fields)
                changed[i][field] ^= 1
                with self.assertRaises(ValueError):
                    place(self.bin, changed)

    def test_distinct_destructors_and_tls(self):
        place = POLL["place"]
        fields = {f["offset"]: f for f in deepcopy(self.fields)}
        first, second = fields[70], fields[432]
        self.assertNotEqual(first["destination"], second["destination"])
        first["destination"], second["destination"] = second["destination"], first["destination"]
        with self.assertRaises(ValueError):
            place(self.bin, list(fields.values()))
        for off in (23, 408):
            self.assertEqual(POLL["displacement"](self.native, off), -0x1130)
            bad = bytearray(self.native)
            bad[off-1] ^= 1
            with self.assertRaisesRegex(ValueError, "rewrite"):
                POLL["compare"](self.bin, bad, self.fields)
        self.assertEqual(POLL["compare"](self.bin, self.native, self.fields), self.row["comparison"])

    def test_report_handoff(self):
        lines = (PACKET / "cleanup.tsv").read_text().splitlines()[1:]
        rows = [line.split("\t") for line in lines]
        self.assertEqual(len(rows), 34)
        self.assertEqual(sum(row[2] != "-" for row in rows), 8)
        for site, _, second, _, tag, events in rows:
            if second != "-":
                continue
            if site == "0x4fafc80":
                self.assertIn("discard:" + tag, events.split(","))
                if "lock" in events.split(","):
                    self.assertIn("unlock,discard:", events)
            if site in ("0x4fafd20", "0x4fafd99"):
                self.assertNotIn("discard", events)


if __name__ == "__main__":
    unittest.main()
