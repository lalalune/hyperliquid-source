"""Offline controls against copies of authenticated instructions, rows and descriptors."""
import unittest

import verify as v


class ScannerCallers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.calls, cls.slots, cls.data, cls.instructions = v.observe()
        raw = v.TARGET.read_bytes()
        cls.target_digest = v.hashlib.sha256(raw).hexdigest()
        text, = [s for s in v.sections(raw) if s["name"] == ".text"]
        cls.code = raw[text["offset"]:text["offset"] + text["size"]]
        cls.base = text["address"]

    def test_callers(self):
        self.assertEqual(self.target_digest, v.SHA)
        v.check(self.calls, self.slots, self.data, self.instructions)
        self.assertEqual([list(self.calls.values()).count(i) for i in v.SCANS], [5, 2, 1])
        for site in self.calls:
            remaining = self.calls.copy()
            del remaining[site]
            with self.assertRaisesRegex(ValueError, "direct scanner calls"):
                v.check(remaining, self.slots, self.data, self.instructions)

    def test_changes_to_key_and_location(self):
        for va, data in self.data.items():
            altered = {**self.data, va: bytes([data[0] ^ 1]) + data[1:]}
            with self.assertRaisesRegex(ValueError, "path data"):
                v.check(self.calls, self.slots, altered, self.instructions)

    def test_redirected_slots(self):
        for va, dest in self.slots.items():
            with self.assertRaisesRegex(ValueError, "relative slots"):
                v.check(self.calls, {**self.slots, va: dest + 1}, self.data, self.instructions)
        with self.assertRaisesRegex(ValueError, "relative slots"):
            v.check(self.calls, {**self.slots, 0: 0x4468e30}, self.data, self.instructions)

    def test_instruction_mutations(self):
        md = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
        md.detail = True
        # Change rel32 targets, JE to JNE, the state offset, and the marker selector.
        changes = {site: 1 for _, site in self.calls}
        changes.update({va: 0 for va in (0x3915dfc, 0x4468cce, 0x25d49d3, 0x5a004e3)})
        changes.update({va: 3 for va in (0x2add0e5, 0x2cc15ba)})
        changes.update({typed - 5: 1 for _, _, typed, _ in v.SCANS.values()})
        changes.update({0x2adcea7: 3, 0x2cc1205: 3, 0x2adceef: 1, 0x2cc1249: 1})
        for va, offset in changes.items():
            body = bytearray(self.code[va - self.base:va - self.base + 15])
            self.assertEqual(v.render(next(md.disasm(body, va, 1))), self.instructions[va])
            body[offset] ^= 1
            altered = {**self.instructions, va: v.render(next(md.disasm(body, va, 1)))}
            with self.assertRaisesRegex(ValueError, hex(va)):
                v.check(self.calls, self.slots, self.data, altered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
