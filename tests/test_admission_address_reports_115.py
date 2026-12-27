"""Check admission callbacks, full rows and address-family disambiguation."""
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-admission-address-reports"
sys.path.insert(0, str(HERE))
import verify_reports as m
import runtime

ref, place = m.r, m.q.place


class AdmissionAddressReports(unittest.TestCase):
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

    def test_schedule(self):
        inputs, callbacks, oracle = runtime.plan()
        self.assertEqual(ref.sha(inputs), "c3914db3ec5eaf0e89e9e1de6b6f1e9b96a9929b03c87818fd0d83fc40ac01ef")
        self.assertEqual(ref.sha(callbacks), "9f253b414deaef8d20397092810524300b6ba6a821c51b2bb0b9546ada3bb643")
        self.assertEqual(ref.sha(oracle), "f35b0a26e39c57287addafe146e7eeeadf1b4c67e70b869739b7b16b32234f40")
        self.assertEqual(len(inputs.splitlines()), 647)
        seen = set()
        peers = []
        for row, text in zip(callbacks.decode().splitlines(), oracle.splitlines(), strict=True):
            kind, label, address = row.split("\t")
            stamp, values = json.loads(text)
            self.assertEqual(stamp, runtime.FIXED)
            self.assertEqual(values, [label, address])
            if kind == "socket":
                self.assertEqual(label.encode(), m.LABEL)
                peers.append(address)
            else:
                self.assertEqual(kind, "ip")
                self.assertNotIn((label, address), seen)
                seen.add((label, address))
        self.assertEqual((len(peers), len(seen)), (13, 160))
        self.assertIn("[::ffff:192.0.2.1]:65535", peers)
        self.assertIn("[2001:db8::7%4294967295]:65535", peers)
        self.assertIn(("2024-02-29T23:59:00", "203.0.113.17"), seen)
        self.assertIn(("2024-03-01T00:00:00", "203.0.113.17"), seen)

    def test_producers(self):
        m.origins()
        ip = self.by_addr[m.EXCESS]
        self.assertEqual([f["offset"] for f in ip["relocations"] if f["destination"] == ref.STAMP],
                         [0x68, 0xD6])
        self.assertEqual(m.q.offsets(m.LIMIT_CLOCK)[5], 0x174)
        self.assertEqual(m.q.offsets(m.RATE_CLOCK)[5], 0x167)
        self.assertEqual(m.q.GOALS[m.EXCESS][12], m.base.V4)
        self.assertEqual(m.q.GOALS[m.LIMIT][4:8], [m.V6, 0x6432770, 0x43B857, 0x64DF6F0])

    def test_display_slots_are_not_interchangeable(self):
        adapters = self.doc["adapters"]
        self.assertEqual([d["family"] for d in adapters], ["SocketAddrV6", "SocketAddrV4", "Ipv6Addr"])
        self.assertEqual(len({d["object_sha256"] for d in adapters}), 1)
        self.assertEqual(len({d["formatter"] for d in adapters}), 3)
        for row in adapters:
            a = row["adapter"]
            target = ref.body(a)
            self.assertEqual(len(target), 9)
            self.assertEqual(ref.sha(target[:5] + bytes(4)), row["object_sha256"])
            self.assertEqual(ref.destination(ref.body(row["caller"]), row["caller"], row["field"]), a)
            self.assertEqual(ref.destination(target, a, 5), row["slot"])
            self.assertEqual(ref.dyn[row["slot"]], row["formatter"])
            for other in adapters:
                if other["adapter"] == a:
                    continue
                changed = target[:5] + struct.pack("<i", other["slot"]-a-9)
                self.assertNotEqual(changed, target)
                self.assertNotEqual(ref.dyn[ref.destination(changed, a, 5)], row["formatter"])

    def test_formatting_tables(self):
        self.assertEqual(len(self.doc["tables"]), 7)
        for addr, methods in self.doc["tables"].items():
            address = int(addr, 16)
            sites, _ = m.table_methods(address)
            self.assertEqual([ref.dyn[address+i] for i in sites], methods)
        self.assertEqual(m.BUFFERS[0x6432770], m.BUFFERS[0x644A750])
        self.assertNotEqual(m.BUFFERS[0x6432770], m.BUFFERS[0x64A0CC0])
        self.assertEqual(m.q.GOALS[0x2A916A0], [0x644A750, m.WRITE])
        self.assertEqual(m.q.GOALS[0x50ED200], [0x64A0CC0, m.WRITE])

    def test_registry(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], HERE.name)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        selected = [w for w in data["windows"] if w.get("evidence") == path]
        self.assertEqual(len(selected), 2)
        self.assertEqual({w["start"] for w in selected}, {m.LIMIT, m.EXCESS})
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
        self.assertEqual(list(self.by_addr), [m.LIMIT, m.EXCESS])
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
        self.assertEqual((cursor, fields, sites), (2769, 71, 14))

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
