"""Coverage, producer and corruption controls for node #115 connection reports."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-connection-close-reports"
sys.path.insert(0, str(HERE))
import check_rows as m
import origins

ref, place = m.r, m.q.place


class ConnectionReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]
        cls.origins = doc["sources"]

    def body(self, r):
        at = r["source_offset"]
        return self.blob[at:at+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_producer_transfers(self):
        sources = origins.producers()
        self.assertEqual(len(sources), 15)
        self.assertEqual(json.loads(json.dumps(sources, sort_keys=True)), self.origins)
        self.assertEqual({r["row"] for r in sources}, set(m.ROWS))
        self.assertEqual(len({r["producer"] for r in sources}), 6)
        for a, paths in origins.SITES.items():
            for site in paths:
                with self.assertRaisesRegex(ValueError, "argument"):
                    origins.producer(a, (*site[:-1], site[-1]+8))
                other = "age" if site[0] != "age" else "terminal"
                with self.assertRaisesRegex(ValueError, "incoming call"):
                    origins.producer(a, (other, *site[1:]))
                addr = 0x605615 if site[3] != 0x605615 else 0x605663
                with self.assertRaisesRegex(ValueError, "literal"):
                    origins.producer(a, (*site[:3], addr, *site[4:]))

    def test_independent_types(self):
        declared = ((0x25EFDC0, 1157, 0x26A71C0), (0x25F4750, 1157, 0x26A71C0),
                    (0x25F0250, 932, 0x25BD380), (0x25F7350, 1099, 0x25BD380),
                    (0x25F4170, 1496, 0x26A71C0), (0x50DF590, 1157, 0x5A2FF40),
                    (0x50E29A0, 1099, 0x50A2AD0), (0x50E9700, 1235, 0x50A2AD0))
        for a, length, ip in declared:
            item = self.by_addr[a]
            self.assertEqual(len(self.body(item)), length)
            dest = [f["destination"] for f in item["relocations"]]
            self.assertEqual(dest.count(ip), 1)
            self.assertLess(dest.index(ip), dest.index(0x14C37F0))
            self.assertEqual(dest.count(0x2506050)+dest.count(0x4FCD860), 2 if a == 0x25F4170 else 1)
        self.assertEqual(len(self.body(self.by_addr[0x4E3DB10])), 653)
        self.assertEqual(self.by_addr[0x4E3DB10]["relocations"][5]["destination"], 0x50E9700)
        self.assertEqual(self.by_addr[0x50E9700]["relocations"][4]["destination"], 0x5A80370)
        self.assertEqual(m.q.offsets(m.RPC)[4:7], [0x10E, 0x12D, 0x13F])

    def test_ownership_and_relocation_maps(self):
        # The borrowed reason uses the same length and destinations as the
        # first owned one. Its two slice loads have different offsets.
        borrowed = self.by_addr[0x25EFDC0]
        owned = self.by_addr[0x25F4750]
        self.assertEqual(borrowed["relocations"], owned["relocations"])
        diff = [i for i, (x, y) in enumerate(zip(self.body(borrowed), self.body(owned), strict=True)) if x != y]
        self.assertEqual(diff, [0x1A9, 0x1AD])
        self.assertNotEqual(place(self.body(owned), borrowed["start"], borrowed["relocations"]),
                            ref.body(borrowed["start"]))
        for a, b in ((0x25F4750, 0x50DF590), (0x25F7350, 0x50E29A0)):
            left, right = self.by_addr[a], self.by_addr[b]
            self.assertEqual(left["source_offset"], right["source_offset"])
            self.assertNotEqual(ref.body(a), ref.body(b))
            with self.assertRaises(ValueError):
                place(self.body(left), a, right["relocations"])

    def test_registry(self):
        from byte_progress import load_registry
        data = load_registry(ROOT)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        def _find_orig(w):
            cur = w
            while isinstance(cur, dict):
                if cur.get("evidence") == path:
                    return cur
                cur = cur.get("prior_candidate")
            return None
        selected = [(w, orig) for w in data["windows"] if (orig := _find_orig(w)) is not None]
        self.assertEqual({w["start"] for w, _ in selected}, set(m.NEW))
        self.assertEqual(sum(w["end"]-w["start"] for w, _ in selected), 9985)
        for w, orig in selected:
            a = w["start"]
            only, = [v for v in data["windows"] if v["target"] == "node115" and
                     v["start"] < w["end"] and a < v["end"]]
            self.assertEqual(w, only)
            self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                             (w["start"], w["end"], w["target_body_sha256"]))
            item = self.by_addr[a]
            self.assertEqual((w["component"], w.get("dependency")), ("foundation", None))
            self.assertEqual(orig["source"]["offset"], item["source_offset"])
            self.assertEqual(orig["source"]["body_sha256"], ref.sha(self.body(item)))
            self.assertEqual(w["target_body_sha256"], ref.sha(ref.body(a)))
            pointer = ["records", self.rows.index(item), "relocations"]
            self.assertEqual(orig["relocations"], dict(path=path, pointer=pointer))
            for file in (orig["source"]["path"], path):
                self.assertEqual(data["evidence_sha256"][file], ref.sha((ROOT / file).read_bytes()))

    def test_bounds_frames_and_placements(self):
        image = m.q.stream.target()
        self.assertEqual(self.sha, ref.SHA)
        self.assertEqual(list(self.by_addr), m.NEW)
        cursor = sites = fields = 0
        positions = {}
        for row in self.rows:
            a = row["start"]
            src, target = self.body(row), ref.body(a)
            if src not in positions:
                positions[src] = cursor
                cursor += len(src)
            self.assertEqual(positions[src], row["source_offset"])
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
        self.assertEqual(cursor, len(self.blob))
        self.assertEqual((len(positions), cursor, fields, sites), (7, 7729, 209, 59))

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
