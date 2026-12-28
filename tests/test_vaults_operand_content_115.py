"""RE-001 #3925: what do the data, call and GOT operands of the 272 vaults functions refer to in our objects and in node #115?"""
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-vaults-operand-content"


class VaultsOperandContent(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputes_and_controls_are_refused(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "content.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-500:] + done.stderr)
        self.assertIn("operands.tsv.gz and counts.json recompute", done.stdout)
        controls = json.loads((PACKET / "counts.json").read_text())["controls"]
        for name in ("address moved by one", "byte of a callee", "byte of a text or constant", "line of a Location", "text behind a pointer"):
            self.assertGreater(controls[name]["tried"], 100, name)
            self.assertEqual(controls[name]["still equal"], 0, name)

    def test_the_current_list(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "current.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-500:] + done.stderr)
        now = json.loads((PACKET / "current.json").read_text())
        self.assertEqual((now["functions"], now["bytes"], now["operands"]), (262, 386587, 7306))
        self.assertEqual((now["equal_by_content"], now["equal_by_name_only"], now["not_shown_equal"]), (4672, 237, 2397))
        self.assertEqual(len(now["functions_without_a_build"]), 30)
        self.assertEqual(now["by_class"]["no build has this body"], 1168)
        self.assertEqual(now["of_these_built_again_by_a_later_packet"], [])
        self.assertEqual(sum(v["tried"] for k, v in now["controls"].items() if k.startswith("records ")), 32)
        self.assertEqual(sum(sum(c.values()) for c in now["joined_since_the_table"].values()), 58)
        self.assertEqual(set(now["joined_since_the_table"]), {"0x51d10d0", "0x50f8a80", "0x561de40"})
        self.assertTrue(all(c["tried"] and not c["still equal"] for c in now["controls"].values()))

    def test_tracker_uses_the_same_two_helpers_in_both_windows(self):
        sys.path.insert(0, str(PACKET))
        import content

        data = json.loads((PACKET / "records/tracker/compiled.json").read_text())
        content.load()
        content.KEYS.update(data["keys"])
        image = content.Image()
        cap, out = content.judge(data, image)
        starts = {0x366AF60: (107, 121), 0x366B040: (101, 115)}
        self.assertEqual(set(out), set(starts))
        self.assertEqual(sum(map(len, out.values())), 6)
        for addr, offsets in starts.items():
            self.assertEqual([out[addr][off][1] for off in offsets], [0x4717440, 0x3ED25B0])
            for _, _, records in out[addr].values():
                self.assertIn(records[0][0], (content.EQ, content.PATH))

        # Reproduce the one-byte discrepancy of the single-width build.
        # Both references through the shared writer must lose credit.
        bad = copy.deepcopy(data)
        writer = next(i for i, addr in cap.same if addr == 0x45927A0)
        self.assertTrue(cap.same_body(writer, 0x45927A0))
        body = bytearray(image.i.read(0x45927A0, 471))
        self.assertEqual(body[35], 0xF8)
        body[35] = 0xFB
        bad["fns"][writer][2] = content.digest(bytes(body), [])
        _, after = content.judge(bad, image)
        for addr, (first, _) in starts.items():
            self.assertNotIn(after[addr][first][2][0][0], content.OK)
            for off in set(out[addr]) - {first}:
                self.assertEqual(out[addr][off], after[addr][off])

    def test_a_changed_record_loses_its_class(self):
        sys.path.insert(0, str(PACKET))
        import content

        data = content.load()
        name, window = next((a, w) for a, w in data["windows"].items() if w["builds"] and any(x[2][0] == "bytes" for x in data["fns"][w["builds"][0][2]][3]))
        image = content.Image()
        classes = lambda d: {off: r[2][0][0] for off, r in content.judge(d, image)[1][int(name, 16)].items()}
        small = {"fns": data["fns"], "windows": {name: dict(window, builds=window["builds"][:1])}}
        before = classes(small)
        bad = copy.deepcopy(small)
        field = next(x for x in bad["fns"][window["builds"][0][2]][3] if x[2][0] == "bytes")
        field[2][1] = "%02x" % (int(field[2][1][:2], 16) ^ 1) + field[2][1][2:]
        after = classes(bad)
        self.assertIn(before[field[0]], content.OK)
        self.assertNotIn(after[field[0]], content.OK)
        self.assertEqual({k for k in before if before[k] != after[k]}, {field[0]})


if __name__ == "__main__":
    unittest.main()
