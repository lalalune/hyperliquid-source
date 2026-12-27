"""Independently check the three transfer flag placements and listener copies."""
import copy
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-gossip-flag-writers"
sys.path.insert(0, str(HERE))
import verify_flags as m
import runtime_greetings
import flow

ref, place = m.r, m.q.place


class GossipFlagWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.doc = doc
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]

    def body(self, r):
        start = r["source_offset"]
        return self.blob[start:start+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_both_listener_paths(self):
        self.assertEqual(m.origins(), self.doc["producers"])
        rows = flow.replay(ref, m.require)
        self.assertEqual(rows, self.doc["paths"])
        self.assertEqual([v["producer"] for v in rows], [0x2ACCEE0, 0x2AD0DB0])
        for row in rows:
            self.assertEqual([step["offset"] for step in row["copies"]],
                             [0x160, 0x10E0, 0x10E0, 0x160, 0x160, 0x160, 0x1D0, 0x1D0])
            self.assertEqual(row["copies"][2]["tracked"], ["rbx", 0x2188])
            self.assertEqual(row["copies"][4]["src"], row["copies"][5]["src"])
            self.assertNotEqual(row["copies"][4]["dst"], row["copies"][5]["dst"])
            self.assertEqual(row["copies"][-1]["tracked"], ["rbx", 0x1278])
            events = [e for e in self.doc["producers"] if e["producer"] == row["producer"]]
            self.assertEqual(sorted(e["name"] for e in events), ["greeting", "state", "state_error"])

    def test_changed_flag_or_copy_breaks_trace(self):
        for entry, initial, _, _, _, _, load, _, _, _, _, _ in flow.SITES:
            cases = [initial+3, load+8]
            path, = [x for x in self.doc["paths"] if x["producer"] == entry]
            cases.append(path["copies"][3]["at"]+2)
            for site in cases:
                code = bytearray(ref.body(entry))
                code[site-entry] ^= 1
                trial = SimpleNamespace(COPY=ref.COPY,
                                        body=lambda a: bytes(code) if a == entry else ref.body(a))
                with self.assertRaises(ValueError, msg=hex(site)):
                    flow.replay(trial, m.require)

    def test_predicates_and_lengths(self):
        before = m.archived()
        for row, old in zip(self.rows, before["unequal"], strict=True):
            a = row["start"]
            offset = row["predicate"]
            source = self.body(row)
            expected = bytes.fromhex("40f6c501" if a == m.HELLO else "41f6c501")
            self.assertEqual(source[offset:offset+4], expected)
            self.assertEqual(source[offset:offset+4], ref.body(a)[offset:offset+4])
            self.assertEqual(len(source), old["source_length"]+1)
            self.assertEqual(row["old_body_sha256"], ref.sha(bytes.fromhex(old["unplaced"])))
            self.assertEqual([f["offset"] for f in row["relocations"]],
                             [f["native_offset"] for f in old["fields"]])
            self.assertIn(0x459FD8, m.q.GOALS[a])
            self.assertIn(0x5F144D, m.q.GOALS[a])
        for raw, word in ((0, b"false"), (1, b"true")):
            self.assertEqual(len(word), raw ^ 5)
            self.assertEqual(ref.read(0x459FD8 if raw & 1 else 0x5F144D, len(word)), word)
        self.assertNotEqual(bool(2), bool(2 & 1))

    def test_timestamp_and_broadcast_groups(self):
        data = runtime_greetings.expected()
        self.assertEqual((len(data), data.count(b"\n")), (74824, 1024))
        self.assertEqual(ref.sha(data), "add416393bcf48cd8e101856274e862b27a10a08d7e4e51c12803aa56694f8e2")
        for i, line in enumerate(data.splitlines()):
            clock, (label, ip, flag) = json.loads(line)
            self.assertEqual(label, "got tcp greeting")
            self.assertEqual(ip, {"Ip": f"192.0.2.{i//4}"})
            self.assertIs(flag, bool(i & 2))
            self.assertEqual(clock, "2024-02-29T23:59:59.001" if i < 512 else "2024-03-01T00:00:00")

    def test_measurement_has_no_personality_slot(self):
        # The 230-byte number path used to fail while formatting a
        # nonexistent pointer in Image.frame, before its CFI comparison.
        image = m.q.stream.target()
        a = m.prior.FLOAT
        self.assertIsNone(image.cies[image.fdes[a]["cie"]]["personality_slot"])
        frame = image.frame(a)
        self.assertEqual(frame["range"], 230)
        self.assertIsNone(frame["personality"])
        self.assertIsNotNone(image.frame(m.ERROR)["personality"])

    def test_registry(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], HERE.name)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        selected = [w for w in data["windows"] if w.get("evidence") == path]
        self.assertEqual(len(selected), 3)
        self.assertEqual({w["start"] for w in selected}, set(m.NEW))
        for w in selected:
            a = w["start"]
            only, = [v for v in data["windows"] if v["target"] == "node115" and
                     v["start"] < w["end"] and a < v["end"]]
            self.assertEqual(w, only)
            item = self.by_addr[a]
            self.assertEqual((w["component"], w.get("dependency")),
                             ("foundation", None))
            self.assertEqual(w["source"]["offset"], item["source_offset"])
            self.assertEqual(w["source"]["body_sha256"], ref.sha(self.body(item)))
            self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
            pointer = ["records", self.rows.index(item), "relocations"]
            self.assertEqual(w["relocations"], dict(path=path, pointer=pointer))
            for file in (w["source"]["path"], path):
                self.assertEqual(data["evidence_sha256"][file], ref.sha((ROOT / file).read_bytes()))

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), m.NEW)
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
            sites += len(row["sites"])
            fields += len(row["relocations"])
            cursor += len(src)
        self.assertEqual(cursor, len(self.blob))
        self.assertEqual((cursor, fields, sites), (3813, 83, 24))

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

    def test_altered_fields(self):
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


if __name__ == "__main__":
    unittest.main()
