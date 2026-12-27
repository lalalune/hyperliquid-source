"""The two socket users, stream key, whole writer and alternate clocked build."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-incoming-stream-writer"
CHECK = runpy.run_path(str(PACKET / "match.py"))
p, r, ROW = CHECK["p"], CHECK["r"], CHECK["ROW"]


class IncomingStream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "records.json").read_text())
        cls.rec, = cls.report["records"]
        cls.body = (PACKET / "row.bin").read_bytes()
        cls.native = r.body(ROW)
        cls.fields = cls.rec["relocations"]

    def test_fresh_serde_and_projected_links(self):
        subprocess.run([sys.executable, "-B", "-u", PACKET / "build.py"], cwd=ROOT, check=True)

    def test_only_the_foundation_row(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], PACKET.name)
        rows = [w for w in data["windows"] if w.get("evidence") ==
                (PACKET / "records.json").relative_to(ROOT).as_posix()]
        window, = rows
        self.assertEqual((window["start"], window["end"]), (0x50E5AE0, 0x50E5FBB))
        self.assertEqual((window["target"], window["component"]), ("node115", "foundation"))
        self.assertIsNone(window.get("dependency"))
        self.assertEqual([w["id"] for w in data["windows"] if w["target"] == "node115" and
                          w["start"] < self.rec["end"] and ROW < w["end"]], [window["id"]])
        self.assertEqual(window["source"]["body_sha256"], r.sha(self.body))
        self.assertEqual(window["target_body_sha256"], r.sha(self.native))
        self.assertEqual(window["relocations"], {"path": window["evidence"],
                                                "pointer": ["records", 0, "relocations"]})
        for name in (window["source"]["path"], window["evidence"]):
            self.assertEqual(data["evidence_sha256"][name], r.sha((ROOT / name).read_bytes()))

    def test_complete_fde_and_fields(self):
        self.assertEqual(r.SHA, self.report["sha256"])
        self.assertEqual(len(self.native), 1243)
        self.assertEqual(len(r.decode(self.native)), 292)
        self.assertEqual(len(self.fields), 27)
        self.assertEqual(self.rec["comparison"], p.compare(self.body, self.native, self.fields))
        self.assertEqual(self.rec["comparison"]["equal_non_relocation_bytes"], 1135)
        self.assertEqual(p.place(self.body, ROW, self.fields), self.native)
        f = CHECK["target"]().frame(ROW)
        self.assertEqual(f["cie"].hex(), self.rec["cie"])
        self.assertEqual(f["cfa"].hex(), self.rec["cfa"])
        self.assertEqual(f["lsda"].hex(), self.rec["table"])
        self.assertEqual([list(site) for site in f["sites"]], self.rec["sites"])
        self.assertEqual(len(f["sites"]), 6)

    def test_inputs_and_both_callers(self):
        CHECK["callers"]()
        self.assertEqual(self.native[0xDD:0xE2], bytes.fromhex("c644242000"))
        self.assertEqual(self.native[0x15C:0x165], bytes.fromhex("498d5720c644242102"))
        self.assertEqual(self.native[0x188:0x197], bytes.fromhex("be42000000b9200000004531c0ff15"))
        key, = [f for f in self.fields if f["destination"] == CHECK["HEX"]]
        socket, = [f for f in self.fields if f["destination"] == CHECK["socket"].ENTRY]
        self.assertEqual((key["offset"], socket["offset"]), (0x197, 0x200))
        self.assertEqual(self.native[0x1F3:0x1F7], bytes.fromhex("4983c740"))
        self.assertEqual(r.read(0x50E5DCD, 5), bytes.fromhex("41c604040a"))
        caller = self.report["clocked"]
        path = PACKET.parent / "RE-008-node115-clocked-consensus-records/bodies.bin"
        pos, start = caller["source_offset"], caller["start"]
        code = path.read_bytes()[pos:pos+561]
        self.assertEqual(r.sha(code), caller["source_body_sha256"])
        self.assertEqual(p.place(code, start, caller["relocations"]), r.body(start))

    def test_reject_changed_fields(self):
        for i in range(len(self.fields)):
            for key in ("offset", "kind", "addend", "width", "destination", "role"):
                altered = deepcopy(self.fields)
                if key == "role":
                    altered[i][key] += "?"
                else:
                    altered[i][key] ^= 1
                with self.assertRaises(ValueError):
                    p.place(self.body, ROW, altered)

    def test_reject_all_byte_and_extent_changes(self):
        for b in (self.body[:-1], self.body + b"\0"):
            with self.assertRaises(ValueError):
                p.place(b, ROW, self.fields)
        for i in range(len(self.body)):
            b = bytearray(self.body)
            b[i] ^= 1
            try:
                other = p.place(b, ROW, self.fields)
            except ValueError:
                continue
            self.assertNotEqual(other, self.native, i)


if __name__ == "__main__":
    unittest.main()
