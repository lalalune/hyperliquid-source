"""Physical evidence controls for the Node115 signed reader family."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_signed_scalar as native


class SignedScalarEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = ROOT / "artifacts/node/115/hl-node"
        cls.raw = cls.binary.read_bytes()
        cls.sections, cls.read = native.image(cls.raw)

    def test_complete_native_family_and_independent_rows(self):
        result = native.verify(self.binary)
        self.assertEqual(result, {"functions": 4, "bytes": 1044, "rows": 298,
                                  "rawEqualRows": True, "targetExecuted": False})

    def test_deleted_or_duplicated_instruction_is_rejected(self):
        start, size, _ = native.FUNCTIONS[0]
        rows = native.capstone_rows((native.PACKET / f"{start:x}.capstone.tsv").read_text())
        for broken in (rows[:8] + rows[9:], rows[:8] + rows[7:], rows[:-1]):
            with self.assertRaises(ValueError):
                native.verify_rows(type(self).read(start, size), start, broken)

    def test_target_instruction_byte_or_address_substitution_is_rejected(self):
        start, size, _ = native.FUNCTIONS[0]
        rows = native.capstone_rows((native.PACKET / f"{start:x}.capstone.tsv").read_text())
        address, raw = rows[8]
        for substituted in ((address + 1, raw), (address, bytes([raw[0] ^ 1]) + raw[1:])):
            broken = rows[:8] + [substituted] + rows[9:]
            with self.assertRaises(ValueError):
                native.verify_rows(type(self).read(start, size), start, broken)

    def test_gnu_tail_loss_cannot_satisfy_the_extent(self):
        start, size, _ = native.FUNCTIONS[2]
        rows = native.gnu_rows((native.PACKET / f"{start:x}.objdump").read_text())
        with self.assertRaises(ValueError):
            native.verify_rows(type(self).read(start, size), start, rows[:-1])

    def test_zero_length_rows_cannot_hide_a_gap(self):
        start, size, _ = native.FUNCTIONS[3]
        rows = native.capstone_rows((native.PACKET / f"{start:x}.capstone.tsv").read_text())
        with self.assertRaises(ValueError):
            native.verify_rows(type(self).read(start, size), start, [(start, b"")] + rows)


    def test_row_operands_must_be_exact(self):
        rows = [(0x1000, b"\x90"), (0x1001, b"\xc3")]
        native.verify_rows(b"\x90\xc3", 0x1000, rows)
        for raw, start, broken in (
                (bytearray(b"\x90\xc3"), 0x1000, rows),
                (b"\x90\xc3", True, [(True, b"\x90\xc3")]),
                (b"\x90\xc3", 0x1000, [(0x1000, bytearray(b"\x90")), (0x1001, b"\xc3")]),
                (b"\x90\xc3", 0x1000, [[0x1000, b"\x90"], [0x1001, b"\xc3"]])):
            with self.assertRaises(ValueError):
                native.verify_rows(raw, start, broken)

    def test_capture_and_decoder_rows_must_be_exact(self):
        class BytesSubclass(bytes):
            pass

        class StrSubclass(str):
            pass

        for blob in (bytearray(self.raw), memoryview(self.raw),
                     BytesSubclass(self.raw), "capture", None):
            with self.assertRaises(ValueError):
                native.image(blob)
        self.assertEqual(
            native.capstone_rows("1000\t90\tnop\t"), [(0x1000, b"\x90")])
        self.assertEqual(
            native.gnu_rows(" 1000:\t90 \tnop"), [(0x1000, b"\x90")])
        for rows in (native.capstone_rows, native.gnu_rows):
            for text in (StrSubclass("1000\t90\tnop\t"),
                         b"1000\t90\tnop\t", None, 0x1000):
                with self.assertRaises(ValueError):
                    rows(text)



import ast as _ast
from pathlib import Path as _Path
import unittest as _ut


def _load_need():
    # Extract need() by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "node115_signed_scalar.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "need"]
    assert len(nodes) == 1
    ns = {"EvidenceError": type("EvidenceError", (Exception,), {})}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "node115_signed_scalar.py", "exec"), ns)
    return ns


class NeedExactTests(_ut.TestCase):
    def test_need_exact(self):
        ns = _load_need()
        for args in [(1, "x"), ("false", "x"), ([1], "x"), (True, 123), (False, None)]:
            with self.assertRaisesRegex(ValueError, "exact bool condition and str message"):
                ns["need"](*args)
        ns["need"](True, "checked fact")


if __name__ == "__main__":
    unittest.main()
