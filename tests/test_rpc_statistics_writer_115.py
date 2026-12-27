"""Complete RPC statistics writer bodies, placements, and a fresh Rust test link."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-rpc-statistics-writer"
PROOF = runpy.run_path(str(PACKET / "proof.py"))
SOURCE = PROOF["prior"]
place = PROOF["place"]


class RpcStatisticsWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((PACKET / "records.json").read_bytes())
        cls.data = (PACKET / "bodies.bin").read_bytes()
        cls.records = doc["records"] + [doc["clocked"]]
        cls.node_sha = doc["sha256"]

    def section(self, r):
        off = r["source_offset"]
        return self.data[off:off+r["end"]-r["start"]]

    def test_fresh_build_and_worker_output(self):
        subprocess.run([sys.executable, "-B", "-u", PACKET / "build.py"], cwd=ROOT, check=True)

    def test_only_two_new_windows(self):
        from byte_progress import load_registry
        registry = load_registry(ROOT)
        starts = {r["start"] for r in self.records[:2]}
        registry["windows"] = [packet_rows(ROOT, [w], PACKET.name)[0] if w["start"] in starts else w
                               for w in registry["windows"]]
        claimed = [w for w in registry["windows"] if w.get("evidence") == str(
            (PACKET / "records.json").relative_to(ROOT))]
        self.assertEqual(len(claimed), 2)
        for i, r in enumerate(self.records[:2]):
            self.assertEqual((r["start"], r["end"]), [(0x50E3570, 0x50E39D9), (0x5113A50, 0x5113C96)][i])
            w, = [x for x in registry["windows"] if x["target"] == "node115" and
                  x["start"] < r["end"] and r["start"] < x["end"]]
            self.assertIn(w, claimed)
            self.assertEqual((w["component"], w.get("dependency")), ("foundation", [None, "vendored-crates"][i]))
            self.assertEqual(w["source"]["offset"], r["source_offset"])
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
            self.assertEqual(w["relocations"], dict(path=w["evidence"], pointer=["records", i, "relocations"]))
            for path in (w["source"]["path"], w["evidence"]):
                self.assertEqual(registry["evidence_sha256"][path], SOURCE.sha((ROOT / path).read_bytes()))

    def test_whole_functions_and_unwind(self):
        self.assertEqual(self.node_sha, SOURCE.SHA)
        self.assertEqual([r["start"] for r in self.records], list(PROOF["GOALS"]))
        image = PROOF["elf"].Image(SOURCE.raw, PROOF["elf"].TARGET_NAMES)
        cursor = 0
        for r in self.records:
            a = r["start"]
            self.assertEqual(r["source_offset"], cursor)
            raw, native = self.section(r), SOURCE.body(a)
            self.assertEqual(r["source_body_sha256"], SOURCE.sha(raw))
            self.assertEqual(r["target_body_sha256"], SOURCE.sha(native))
            self.assertEqual(place(raw, a, r["relocations"]), native)
            self.assertEqual(PROOF["compare"](raw, native, r["relocations"]), r["comparison"])
            frame = image.frame(a)
            self.assertEqual((r["cie"], r["cfa"], r["table"], r["personality"]),
                             (frame["cie"].hex(), frame["cfa"].hex(),
                              (frame["lsda"] or b"").hex(), frame["personality"]))
            self.assertEqual(r["sites"], [list(s) for s in frame["sites"] or []])
            cursor += len(raw)
        self.assertEqual(cursor, len(self.data))
        self.assertEqual(cursor, 3570 + 548)

    def test_mutate_every_object_byte_and_extent(self):
        for r in self.records:
            raw = self.section(r)
            a, fields = r["start"], r["relocations"]
            native = SOURCE.body(a)
            for trial in (raw[:-1], raw + b"\0"):
                with self.assertRaises(ValueError):
                    place(trial, a, fields)
            for i in range(len(raw)):
                trial = bytearray(raw)
                trial[i] ^= 1
                try:
                    rebound = place(trial, a, fields)
                except ValueError:  # Nonzero compiler placeholder.
                    continue
                self.assertNotEqual(rebound, native, (hex(a), i))

    def test_reject_stale_fields_and_endpoints(self):
        for r in self.records:
            raw = self.section(r)
            for i in range(len(r["relocations"])):
                for key in ("offset", "width", "addend", "kind", "destination", "role"):
                    bad = deepcopy(r["relocations"])
                    if key == "role":
                        bad[i][key] += "?"
                    else:
                        bad[i][key] ^= 1
                    with self.assertRaises(ValueError):
                        place(raw, r["start"], bad)

    def test_two_distinct_inputs_share_the_pair_writer(self):
        row = SOURCE.body(SOURCE.ROW)
        fields = [r for r in self.records[0]["relocations"] if r["destination"] == SOURCE.PAIR]
        self.assertEqual([r["offset"] for r in fields], [0x174, 0x185])
        instructions = {i.address + SOURCE.ROW: i for i in SOURCE.decode(row)}
        self.assertEqual(instructions[0x50E36BC].bytes, bytes.fromhex("498d4720"))
        self.assertEqual(instructions[0x50E36E0].bytes, bytes.fromhex("4889c6"))
        self.assertEqual(instructions[0x50E36E8].bytes, bytes.fromhex("4983c738"))
        self.assertEqual(instructions[0x50E36F1].bytes, bytes.fromhex("4c89fe"))
        self.assertEqual(instructions[0x50E36C4].bytes[-1], ord("["))
        self.assertEqual(sum(i.bytes[-1] == 10 and i.op_str.endswith(", 0xa")
                             for i in instructions.values()), 1)
        for site in (0x50E36E3, 0x50E36F4):
            ins = instructions[site]
            self.assertEqual(ins.bytes[0], 0xE8)
            self.assertEqual(SOURCE.destination(ins.bytes, site, 1), SOURCE.PAIR)


if __name__ == "__main__":
    unittest.main()
