"""RE-005 #3912. Negative controls for the #115 trailingStop writer and CFI."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-005-node115-trailing-stop-frames"
SPEC = importlib.util.spec_from_file_location("trailing_frames_115", PACKET/"verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


def changed(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset+1:]


class TrailingFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((PACKET/"frames.json").read_bytes())
        cls.old, = json.loads((proof.PRETTY/"census.json").read_bytes())["records"]
        cls.report = json.loads((proof.ENUM/"comparison.json").read_bytes())
        cls.refs = cls.old["target_operands"]
        cls.bodies = {"option": (proof.ENUM/"body.bin").read_bytes(),
                      "price": (proof.PRETTY/"bodies.bin").read_bytes()}

    def test_complete_comparison(self):
        log = io.StringIO()
        with redirect_stdout(log):
            proof.main()
        self.assertEqual(log.getvalue(), (PACKET/"comparison.log").read_text(encoding='utf-8'))
        self.assertEqual(log.getvalue().count("CFA at calls {128: 48}"), 3)
        self.assertEqual(log.getvalue().count("all 95 regions paired"), 2)

    def test_wrong_frame_and_stack(self):
        for mode, body in self.bodies.items():
            record = self.data[mode]
            fde = bytes.fromhex(record["fde"])
            frame = record["frame"]
            code = proof.decode(body)
            report = self.report if mode == "option" else self.old
            _, stops = proof.references(code, body, report["object_relocations"], self.refs, False)
            for offset in (0, 4, 8, 12, 16):
                with self.subTest(mode=mode, field=offset), self.assertRaises(ValueError):
                    proof.frame_rows(proof.CIE, changed(fde, offset), frame, len(body))
            # Keep the correct range and pointers but exchange the two epilogue advances.
            other = self.data["price" if mode == "option" else "option"]
            swapped = fde[:52] + bytes.fromhex(other["fde"])[52:]
            for corrupt in (swapped, changed(fde, 40), changed(fde, 54), changed(fde, 76)):
                with self.subTest(mode=mode, fde=corrupt.hex()), self.assertRaises(ValueError):
                    rows = proof.frame_rows(proof.CIE, corrupt, frame, len(body))
                    proof.stack(code, rows, stops)
            rows = proof.frame_rows(proof.CIE, fde, frame, len(body))
            for offset in (13, 1687 if mode == "option" else 1690):
                with self.subTest(mode=mode, stack=offset), self.assertRaises(ValueError):
                    proof.stack(proof.decode(changed(body, offset)), rows, stops)

    def test_all_references(self):
        image = proof.x86.load_image(expected=proof.SHA)
        body = proof.read(image, proof.VA, 2667)
        proof.target_refs(image, body, self.refs)
        self.assertEqual(len(self.refs), 61)
        for row in self.refs:
            with self.subTest(offset=row["offset"]), self.assertRaisesRegex(ValueError, "destination"):
                proof.target_refs(image, changed(body, row["offset"]), self.refs)

    def test_scheduling_and_branch_controls(self):
        body = self.bodies["option"]
        saved = self.data["option"]
        rows = proof.frame_rows(proof.CIE, bytes.fromhex(saved["fde"]), saved["frame"], len(body))
        code = proof.decode(body)
        refs, stops = proof.references(code, body, self.report["object_relocations"], self.refs, False)
        states = proof.stack(code, rows, stops)
        expected = proof.paths("option", body, code, refs, states)
        # Capacity, two spills, padding, writer load, cold reserve argument.
        for offset in (1082, 1093, 1098, 1358, 1550, 2293):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "local schedule"):
                wrong = changed(body, offset)
                proof.paths("option", wrong, proof.decode(wrong), refs, states)
        # Preserve instruction boundaries while inverting each conditional.
        conds = [i for i in code.values() if i.op == "jcc"]
        self.assertEqual(len(conds), 48)
        for i in conds:
            wrong = changed(body, i.va+i.imm_at-1)
            with self.subTest(branch=i.va):
                try:
                    actual = proof.paths("option", wrong, proof.decode(wrong), refs, states)
                except ValueError as err:
                    self.assertEqual(str(err), "full buffer edge")
                else:
                    self.assertNotEqual(actual, expected)
