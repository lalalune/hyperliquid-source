"""Check actual requester outcomes, writer boundaries and both compiled line placements."""
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-borrowed-rpc-reports"
sys.path.insert(0, str(HERE))
import check_rpc as m
import runtime

ref, place = m.r, m.q.place


class BorrowedRpcReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((HERE / "records.json").read_bytes())
        cls.rows = doc["records"]
        cls.by_addr = {r["start"]: r for r in cls.rows}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.sha = doc["sha256"]

    def body(self, r):
        start = r["source_offset"]
        return self.blob[start:start+r["end"]-r["start"]]

    def test_standard_and_tuned_rust(self):
        subprocess.run([sys.executable, "-B", "-u", HERE / "build.py"], cwd=ROOT, check=True)

    def test_requester_vectors_and_lengths(self):
        source, packed, oracle = runtime.plan()
        inputs = source.decode().splitlines()
        self.assertEqual(inputs[8:], [f"length:{i}" for i in range(301)])
        self.assertEqual(ref.sha(packed), "8ccfe8bbde9fdcb21e948867c0c6f81e3622b5457248685d2317292cb2967522")
        self.assertEqual(ref.sha(oracle), "fee33520d5de48fdeae130be996b10d90ea3ccd05ade0840c8708ef58f4a7d21")
        self.assertEqual(len(inputs), 309)
        flags = []
        cursor = 0
        for index, line in enumerate(oracle.splitlines()):
            stamp, (label, query, result) = json.loads(line)
            self.assertEqual((stamp, label), ("2024-02-29T07:08:09.010203", "Rpc requester response"))
            self.assertEqual(query, {"after_round": index, "until_block_hash": "0x" + "42"*32})
            bit = packed[cursor]
            flags.append(bit)
            cursor += 1
            if bit == 2:
                self.assertEqual(result, {"Err": "RpcNoPeerResponse"})
                continue
            n, = struct.unpack_from("<Q", packed, cursor)
            cursor += 8
            self.assertEqual(bit, int(n != 0))
            digest = "0x" + packed[cursor:cursor+32].hex() if bit else None
            cursor += 32*bit
            self.assertEqual(result, {"Ok": {"n": n, "last_block_hash": digest}})
            if index >= 8:
                self.assertEqual(n, index-8)
        self.assertEqual([flags.count(i) for i in range(3)], [2, 302, 5])
        self.assertEqual(cursor, len(packed))

    def test_origins_and_field_selection(self):
        m.origins()
        self.assertEqual(m.q.GOALS[m.RESULT][2:6], [m.ERR, 0x93A177, ref.ESC, m.OK])
        self.assertEqual([m.q.GOALS[m.OK][i] for i in (1, 3)], [m.COUNT, m.HASH])
        self.assertEqual(ref.read(0x91996F, 16), b"nlast_block_hash")
        self.assertEqual(ref.read(0x93A177, 5), b"OkErr")
        self.assertEqual(m.q.offsets(m.RESULT)[2:6], [0xA9, 0x100, 0x10D, 0x153])
        for _, _, _, _, _, _, clock, row in m.PATHS:
            self.assertEqual(len(ref.body(clock)), 516)
            self.assertEqual(m.q.GOALS[clock][5], row)
            self.assertEqual(m.q.offsets(clock)[5], 0x15D)
        self.assertEqual([dest["offset"] for dest in self.by_addr[m.DROP]["relocations"]
                          if dest["destination"] == ref.ESC], [0x101, 0x1A3, 0x215])
        self.assertEqual([dest["offset"] for dest in self.by_addr[m.REPLY]["relocations"]
                          if dest["destination"] in (m.q.QUERY, m.RESULT)], [0x138, 0x173])
        self.assertNotIn(m.TIMEOUT, self.by_addr)
        self.assertNotIn(m.ERR, self.by_addr)

    def test_registry(self):
        from byte_progress import load_registry
        from packet_files import as_registered
        data = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        data["windows"] = as_registered(data["windows"], HERE.name)
        path = (HERE / "records.json").relative_to(ROOT).as_posix()
        selected = [w for w in data["windows"] if w.get("evidence") == path]
        self.assertEqual(len(selected), 2)
        self.assertEqual({w["start"] for w in selected}, {m.REPLY, m.DROP})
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
        self.assertEqual(list(self.by_addr), [m.REPLY, m.DROP])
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
        self.assertEqual((cursor, fields, sites), (2374, 49, 12))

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
