"""Static checks for the #115 fixed greeting writer."""
import copy
import json
from pathlib import Path
import runpy
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-005-ser-a-greeting-records"
V = runpy.run_path(str(ITEM / "verify.py"))


class GreetingRecords115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tgt, cls.image = V["V"]["target"]()
        cls.saved = json.loads((ITEM / "records.json").read_text())
        cls.bodies = (ITEM / "bodies.bin").read_bytes()

    def test_registered_comparison(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-ser-a-greeting-records/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/probe.rs', 'offline.log', 'records.json', 'verify.py'])
        subprocess.run(["sha256sum", "--check", "--quiet", "MANIFEST.sha256"], cwd=ITEM, check=True)
        V["verify"](self.saved, self.bodies, self.tgt, self.image)
        reg = V["bp"].load_registry(ROOT)
        row = self.saved["records"][0]
        self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 549)
        self.assertFalse(row["comparison"]["raw_equal"])
        self.assertEqual(self.saved["loop_control"]["size"], 581)
        hits = [w for w in reg["windows"] if w["id"] == V["ID"]]
        if not hits:
            # Registered elsewhere: main already credits this exact FDE to the
            # RE-005 vec-writer window (now RE-005-node115-serialization-relocation-fields),
            # so this partial comparison was never added. Require the same extent and target bytes.
            other, = [w for w in reg["windows"] if w["target"] == "node115"
                      and w["start"] < row["end"] and row["start"] < w["end"]]
            self.assertNotEqual(other["source"]["path"], V["PACKET"] + "/bodies.bin")
            self.assertEqual((other["start"], other["end"], other["target_body_sha256"], other["component"]),
                             (row["start"], row["end"], row["target_body_sha256"], "serialization"))
            return
        hit, = hits
        self.assertEqual(hit, V["window"](row))
        for name in ("bodies.bin", "records.json"):
            self.assertEqual(reg["evidence_sha256"][V["PACKET"]+"/"+name],
                             V["bp"].digest((ITEM/name).read_bytes()))

    def test_callee_corruptions(self):
        for index, row in enumerate(self.saved["records"]):
            for i in range(len(row["relocations"])):
                with self.subTest(row=index, operand=i):
                    bad = copy.deepcopy(self.saved)
                    bad["records"][index]["relocations"][i]["symbol"] = "other"
                    with self.assertRaises(ValueError):
                        V["verify"](bad, self.bodies, self.tgt, self.image)

    def test_wrong_allocator_or_error_slot(self):
        slots = [slot for _, edges in V["LIMITS"].values() for _, slot, _, _ in edges]
        for slot in slots + [0x64df498]:
            with self.subTest(slot=slot):
                bad = copy.copy(self.image)
                bad.relative = dict(self.image.relative)
                bad.relative[slot] += 1
                with self.assertRaises(ValueError):
                    V["verify"](self.saved, self.bodies, self.tgt, bad)

    def test_extent_operand_and_control(self):
        for field in ("extent", "relocation", "control", "unwind"):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.saved)
                row = bad["records"][0]
                if field == "extent":
                    row["end"] -= 1
                elif field == "relocation":
                    row["relocations"][2]["offset"] += 1
                elif field == "control":
                    bad["loop_control"]["size"] = 597
                else:
                    row["unwind"]["cie"] = "00"
                with self.assertRaises(ValueError):
                    V["verify"](bad, self.bodies, self.tgt, self.image)


if __name__ == "__main__":
    unittest.main()
