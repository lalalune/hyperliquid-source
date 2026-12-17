"""RE-002 #3929 · Held-out http 0.2.12 and sysroot cleanup placements."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-deps-wave-http"
m = runpy.run_path(str(PACKET / "replay.py"))


class HeaderPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler = json.loads((PACKET / "compiler.json").read_bytes())

    def test_exact_images(self):
        code, result = m["replay"](self.compiler)
        self.assertEqual((PACKET / "placed.bin").read_bytes(), code)
        self.assertEqual(json.loads((PACKET / "comparison.json").read_bytes()), json.loads(json.dumps(result)))
        self.assertEqual((len(code), len(result["records"])), (7128, 15))
        self.assertEqual(sum(len(r["bindings"]) for r in result["records"]), 166)
        self.assertTrue(all(r["after"]["raw_equal"] for r in result["records"]))

    def test_blind_plan(self):
        data, secs, frames, capture = m["copies"]["image"]()
        locations = m["copies"]["scan"]["locations"](data, secs)
        expected = m["plan"](self.compiler, frames, capture, locations)
        tested = {a: tag for a, tag, _ in expected[0]}

        def blinded(a):
            if a not in tested:
                return capture(a)
            self.assertNotEqual(tested[a], "reserve")
            raw = bytearray(capture(a))
            for f in self.compiler[tested[a]]["fields"]:
                raw[f["offset"]:f["offset"]+4] = bytes(4)
            return bytes(raw)

        self.assertEqual(expected, m["plan"](self.compiler, frames, blinded, locations))
        del locations[0x63fe948]
        with self.assertRaisesRegex(ValueError, "Location pairs"):
            m["plan"](self.compiler, frames, blinded, locations)

    def test_tls_and_call_mutations(self):
        template = self.compiler["reserve"]
        raw = bytearray.fromhex(template["hex"])
        raw[183] ^= 1
        row = json.loads((PACKET / "comparison.json").read_bytes())["records"][0]
        bindings = {int(i): v for i, v in row["bindings"].items()}
        with self.assertRaisesRegex(ValueError, "TLS form"):
            m["place"](dict(template, hex=raw.hex()), row["start"], bindings)
        bindings[736] += 16
        shifted = m["place"](template, row["start"], bindings)
        self.assertNotEqual(m["digest"](shifted), row["target_body_sha256"])
