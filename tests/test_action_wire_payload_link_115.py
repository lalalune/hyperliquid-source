"""Independent node #115 payload placement, including wrong same-layout calls."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-i3912-payload-link"
P = runpy.run_path(str(PACKET / "place.py"))


class PayloadLink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = P["model"].load_image(expected=P["SHA"])
        cls.object = json.loads((PACKET / "object.json").read_text(encoding='utf-8'))
        cls.rust = bytes.fromhex((P["PRIOR"] / "rebuilt.hex").read_text(encoding='utf-8'))[:8648]
        cls.code, cls.cells, cls.report = P["check"](cls.image, cls.object)

    def test_holdout_and_archives(self):
        self.assertEqual(self.code, (PACKET / "dispatch.bin").read_bytes())
        self.assertEqual(self.cells, (PACKET / "table.bin").read_bytes())
        self.assertEqual(P["encode"](self.report), (PACKET / "placement.json").read_bytes())
        self.assertEqual(len(self.report["operands"]), 22)
        self.assertEqual(len(set(self.report["arms"])), 92)
        self.assertEqual(self.report["first_cell_matches"], [0x79b120])
        self.assertEqual(self.report["incoming"], 0x64e8120)

    def test_registry_uses_compiler_input(self):
        import hashlib
        proposal = P["candidate"](self.code, self.object)
        self.assertEqual(set(proposal), {"schema_version", "windows"})
        row, = proposal["windows"]
        self.assertEqual((row["start"], row["end"]), (0x36c3180, 0x36c3180 + len(self.rust)))
        src = row["source"]
        self.assertEqual((src["encoding"], src["offset"], src["length"]), ("hex", 0, len(self.rust)))
        self.assertEqual(src["body_sha256"], hashlib.sha256(self.rust).hexdigest())
        self.assertNotEqual(src["body_sha256"], row["target_body_sha256"])
        self.assertEqual(row["target_body_sha256"], hashlib.sha256(self.code).hexdigest())
        self.assertEqual(row["relocations"]["pointer"], ["dispatch", "fields"])
        self.assertEqual(P["ROOT"] / row["relocations"]["path"], PACKET / "object.json")
        self.assertEqual(P["ROOT"] / src["path"], P["PRIOR"] / "rebuilt.hex")

    def test_same_code_needs_the_typed_wrapper(self):
        routes = self.report["typed"]
        for group in [(40, 48), (61, 62), (11, 73, 76)]:
            for i in group:
                self.assertEqual(set(routes[i]["unmasked_hits"]), {routes[k]["receiver"] for k in group})
        swapped = dict(routes)
        swapped[61], swapped[62] = routes[62], routes[61]
        fields = self.object["dispatch"]["fields"]
        wrong, _ = P["link"](self.rust, fields, self.report["table"], self.report["finish"], swapped)
        self.assertTrue(P["compare"](wrong, self.code, fields)["relocation_qualified"])
        self.assertNotEqual(wrong, self.code)

    def test_wrong_rela_and_switch(self):
        fields = self.object["dispatch"]["fields"]
        args = self.report["table"], self.report["finish"], self.report["typed"]
        for bad in [fields[:-1], [dict(fields[0], kind=9), *fields[1:]],
                    [dict(fields[0], addend=0), *fields[1:]]]:
            with self.assertRaises(ValueError):
                P["link"](self.rust, bad, *args)
        altered = list(self.object["table"])
        altered[-1] = dict(altered[-1], addend=altered[-1]["addend"] + 1)
        with self.assertRaises(ValueError):
            P["find_table"](self.image, altered)

    def test_held_out_reads_and_frame_damage(self):
        with self.assertRaisesRegex(ValueError, "held-out"):
            P["code_at"](self.image, 0x36c3180)
        frames = dict(self.object)
        raw = bytearray.fromhex(frames["dispatch"]["fde"])
        raw[20] ^= 1
        frames["dispatch"] = dict(frames["dispatch"], fde=raw.hex())
        with self.assertRaisesRegex(ValueError, "linked FDE"):
            P["frames"](self.image, frames, {"dispatch": 0x36c3180})

    def test_ambiguous_or_wrong_slot(self):
        from collections import defaultdict
        index = defaultdict(list)
        for va, end in self.image.fde_ends.items():
            index[end-va].append(va)
        relatives = self.image.relative()
        self.assertNotIn(0, relatives)
        relatives[0] = self.report["typed"][1]["receiver"]
        try:
            with self.assertRaisesRegex(ValueError, "ambiguous GOT"):
                P["typed_links"](self.image, index)
        finally:
            relatives.pop(0)


if __name__ == "__main__":
    unittest.main()
