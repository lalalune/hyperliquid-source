"""Direct, fixed-time and negative comparisons for the #115 gossip reports."""
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-gossip-transfer-reports"
sys.path.insert(0, str(HERE))
import census_check
import match_gossip as m
import producers

census = census_check.census
ref, place = m.r, m.q.place


class GossipTransfers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]
        cls.short = doc["unequal"]
        cls.origins = doc["producers"]

    def body(self, r):
        at = r["source_offset"]
        return self.blob[at:at+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_candidate_scan_is_bounded(self):
        # 48 0f 45 e8 is cmovne. The final byte looks like a call.
        embedded = bytes.fromhex("480f45e8") + struct.pack("<i", -100)
        actual = b"\xe8" + struct.pack("<i", 0x100-13)
        buf = embedded + actual
        with self.assertRaisesRegex(ValueError, "call target"):
            census.index_calls(0, buf)
        with self.assertRaisesRegex(ValueError, "call target"):
            census.calls_in(0, buf, 0, len(buf))
        self.assertEqual(census.index_calls(0, buf, byte_scan=True), {0x100: [8]})
        self.assertEqual(census.calls_in(0, buf, 0, len(buf), byte_scan=True), [(8, 0x100)])
        lea = b"\x48\x8d\x05"
        addresses = lea + struct.pack("<i", -99) + lea + struct.pack("<i", 0x100-14)
        with self.assertRaisesRegex(ValueError, "lea target"):
            census.index_leas(0, addresses)
        self.assertEqual(census.index_leas(0, addresses, byte_scan=True), {0x100: [7]})
        for operation in (census.index_calls, census.index_leas):
            with self.assertRaises(ValueError):
                operation(-1, buf, byte_scan=True)
            with self.assertRaises(ValueError):
                operation(0, bytearray(buf), byte_scan=True)
            with self.assertRaises(ValueError):
                operation((1 << 64)-1, buf, byte_scan=True)
        # A legal window can contain an unrepresentable upward displacement.
        self.assertEqual(census.index_calls((1 << 64)-5, actual, byte_scan=True), {})

    def test_whole_census(self):
        calls, ignored = census_check.audit(ref)
        self.assertEqual(len(calls), 96)
        self.assertEqual({pc for _, pc, name, _ in ignored if name == "cmovne"},
                         {0x25ECD97, 0x25EF2C7, 0x25F70C4})
        self.assertEqual(len(set(calls)), 96)
        for row in m.ROWS:
            code = ref.body(row)
            off = m.q.offsets(row)[m.q.GOALS[row].index(m.q.LINE)]
            self.assertEqual(code[off-1], 0xE8)
            self.assertIn(row+off-1, calls)

    def test_actual_producers(self):
        got = producers.producers()
        self.assertEqual(len(got), 13)
        self.assertEqual(json.loads(json.dumps(got, sort_keys=True)), self.origins)
        self.assertEqual({r["row"] for r in got}, set(m.ROWS))
        for a, sites in producers.PATHS.items():
            for name, (lea, pc, sp) in sites.items():
                with self.assertRaisesRegex(ValueError, "record pointer"):
                    producers.producer(a, name, (lea, pc, sp+8))
                other = "state" if name != "state" else "kvs"
                with self.assertRaisesRegex(ValueError, "incoming call"):
                    producers.producer(a, other, (lea, pc, sp))

    def test_registry_only_places_equal_extents(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], HERE.name)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        selected = [w for w in data["windows"] if w.get("evidence") == path]
        self.assertEqual({w["start"] for w in selected}, {0x25EC3D0, 0x25F4D70, 0x25F65E0, 0x25F0600})
        self.assertEqual(sum(w["end"]-w["start"] for w in selected), 4582)
        for w in selected:
            a = w["start"]
            only, = [v for v in data["windows"] if v["target"] == "node115" and
                     v["start"] < w["end"] and a < v["end"]]
            self.assertEqual(w, only)
            item = self.by_addr[a]
            self.assertEqual((w["component"], w.get("dependency")), ("foundation", None))
            self.assertEqual(w["source"]["offset"], item["source_offset"])
            self.assertEqual(w["source"]["body_sha256"], ref.sha(self.body(item)))
            self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
            pointer = ["records", self.rows.index(item), "relocations"]
            self.assertEqual(w["relocations"], dict(path=path, pointer=pointer))
            for file in (w["source"]["path"], path):
                self.assertEqual(data["evidence_sha256"][file], ref.sha((ROOT / file).read_bytes()))

    def test_flag_cases(self):
        self.assertEqual({rec["start"] for rec in self.short}, set(m.FLAG_POS))
        self.assertEqual(sum(len(rec["fields"]) for rec in self.short), 83)
        self.assertEqual(sum(rec["instructions"] for rec in self.short), 897)
        for case in self.short:
            a = case["start"]
            self.assertNotIn(a, self.by_addr)
            raw = bytes.fromhex(case["unplaced"])
            self.assertEqual(case["source_sha256"], ref.sha(raw))
            self.assertEqual(len(raw)+1, len(ref.body(a)))
            self.assertEqual(case["target_sha256"], ref.sha(ref.body(a)))
            with self.assertRaisesRegex(ValueError, "whole FDE"):
                place(raw, a, case["fields"])
            fields = [{k: v for k, v in f.items() if k != "native_offset"} for f in case["fields"]]
            rebuilt = m.intermediate(a, raw, fields, case["compiler_sites"])
            self.assertEqual(json.loads(json.dumps(rebuilt, sort_keys=True)), case)
            for pos in range(len(fields)):
                altered = copy.deepcopy(fields)
                altered[pos]["destination"] ^= 1
                with self.assertRaisesRegex(ValueError, "flag field identity"):
                    m.intermediate(a, raw, altered, case["compiler_sites"])
            for off in (0, case["flag_test"]+2, len(raw)-1, *(f["offset"] for f in fields)):
                bad = bytearray(raw)
                bad[off] ^= 1
                with self.assertRaises((ValueError, KeyError)):
                    m.intermediate(a, bytes(bad), fields, case["compiler_sites"])

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), [a for a in m.q.GOALS if a not in m.FLAG_POS])
        cursor = sites = fields = 0
        for row in self.rows:
            a = row["start"]
            self.assertEqual(cursor, row["source_offset"])
            src, target = self.body(row), ref.body(a)
            self.assertEqual(row["source_body_sha256"], ref.sha(src))
            self.assertEqual(row["target_body_sha256"], ref.sha(target))
            self.assertEqual(place(src, a, row["relocations"]), target)
            self.assertEqual(row["comparison"], m.p.compare(src, target, row["relocations"]))
            f = image.frame(a)
            self.assertEqual((row["cie"], row["cfa"], row["table"], row["personality"]),
                             (f["cie"].hex(), f["cfa"].hex(), (f["lsda"] or b"").hex(), f["personality"]))
            self.assertEqual(row["sites"], [list(s) for s in f["sites"] or []])
            cursor += len(src)
            sites += len(row["sites"])
            fields += len(row["relocations"])
        self.assertEqual(cursor, len(self.blob))
        self.assertEqual((len(self.rows), cursor, fields, sites), (26, 12368, 281, 66))

    def test_mutate_all_bytes_and_extents(self):
        for row in self.rows:
            a, fields = row["start"], row["relocations"]
            raw, want = self.body(row), ref.body(a)
            for trial in (raw[:-1], raw + b"\0"):
                with self.assertRaises(ValueError):
                    place(trial, a, fields)
            for i in range(len(raw)):
                trial = bytearray(raw)
                trial[i] ^= 1
                try:
                    placed = place(trial, a, fields)
                except ValueError:
                    continue
                self.assertNotEqual(placed, want, (hex(a), i))

    def test_altered_fields_and_twins(self):
        for row in self.rows:
            src = self.body(row)
            for i in range(len(row["relocations"])):
                for key in ("offset", "width", "kind", "role", "addend", "destination"):
                    bad = copy.deepcopy(row["relocations"])
                    if key == "role":
                        bad[i][key] += "?"
                    else:
                        bad[i][key] ^= 1
                    with self.assertRaises(ValueError):
                        place(src, row["start"], bad)
        for a, b in ((0x2D4CEA0, 0x2D4DE70), (0x2D4D750, 0x2D4D9D0), (0x231E050, 0x14CAC50)):
            # The raw bodies are identical. The calls bind different copies.
            self.assertEqual(self.body(self.by_addr[a]), self.body(self.by_addr[b]))
            self.assertNotEqual(ref.body(a), ref.body(b))


if __name__ == "__main__":
    unittest.main()
