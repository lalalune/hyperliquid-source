import copy
import importlib.util
import inspect
import json
from pathlib import Path
import platform
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-router-request-wrappers"
SPEC = importlib.util.spec_from_file_location("router_request_wrappers_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class RouterRequestWrappers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = v.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
        cls.rows = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["objects"]

    def rejected(self, rows):
        with self.assertRaises(ValueError):
            v.check(self.frames, rows)

    def test_all_functions(self):
        records = v.check(self.frames, self.rows)
        self.assertEqual(len(records), 18)
        self.assertEqual(sum(len(r["body"]) for r in records), 3700)

    def test_every_body_byte_matters(self):
        slots = {**self.frames.image.relative(), **v.imports(self.frames.image)}
        for name, (starts, plan) in v.TARGETS.items():
            for index, start in enumerate(starts):
                target = self.frames.read(start, self.frames.get(start)["size"])
                good = [r for r in self.rows[name] if len(r["body"]) == 2 * len(target)]
                body, fields = bytes.fromhex(good[0]["body"]), good[0]["relocations"]
                self.assertEqual(v.place(self.frames, slots, start, index, plan, body, fields), target)
                for at in range(len(body)):
                    changed = bytearray(body)
                    changed[at] ^= 1
                    try:
                        placed = v.place(self.frames, slots, start, index, plan, bytes(changed), fields)
                    except ValueError:
                        continue
                    self.assertNotEqual(placed, target, (name, hex(start), at))

    def test_swapped_copies(self):
        for name in ("reserve", "vote_global", "distribute", "delegate", "link", "finalized", "stream"):
            starts, plan = v.TARGETS[name]
            slots = {**self.frames.image.relative(), **v.imports(self.frames.image)}
            row = self.rows[name][0]
            target = self.frames.read(starts[0], self.frames.get(starts[0])["size"])
            placed = v.place(self.frames, slots, starts[0], 1, plan, bytes.fromhex(row["body"]), row["relocations"])
            self.assertNotEqual(placed, target, name)

    def test_changed_records(self):
        for name, key in (("link", "cfi"), ("stream", "cie")):
            rows = copy.deepcopy(self.rows)
            for row in rows[name]:
                row[key] = ("00" if row[key][:2] != "00" else "01") + row[key][2:]
            self.rejected(rows)
        rows = copy.deepcopy(self.rows)
        for row in rows["finalized"]:
            row["locations"][0][1] += 1
        self.rejected(rows)
        rows = copy.deepcopy(self.rows)
        for row in rows["csigner"]:
            row["relocations"].reverse()
        self.rejected(rows)

    def test_registered_windows(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        records = v.check(self.frames, self.rows)
        self.assertLessEqual({(r["start"], r["end"]) for r in records}, {(w["start"], w["end"]) for w in shard})



class CrossHostTarget(unittest.TestCase):
    def test_rebuild_names_linux_target_off_linux_host(self):
        expected = [] if (sys.platform, platform.machine()) == ("linux", "x86_64") else ["--target=x86_64-unknown-linux-gnu"]
        self.assertEqual(v.CROSS_FLAGS, expected)
        # Both the cargo dependency build and the rustc object rebuild must name the target,
        # otherwise the extern rlib and the compared ELF objects are host objects off Linux.
        src = inspect.getsource(v.compile_sources)
        self.assertEqual(src.count("*CROSS_FLAGS"), 2)
        self.assertIn("X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_OVERRIDE", src)


if __name__ == "__main__":
    unittest.main()
