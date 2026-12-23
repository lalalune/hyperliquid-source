import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-bufwriter-drop"
spec = importlib.util.spec_from_file_location("abci_bufwriter_drop_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AbciBufwriterDrop115(unittest.TestCase):
    def test_extent_mismatch_and_static_bindings(self):
        result = verify.audit()
        self.assertEqual(result["target_bytes"], 348)
        self.assertEqual(result["candidate_bytes"], 340)
        self.assertEqual(result["comparison_mode"], "extent-mismatch")
        self.assertEqual(result["target_error_destructor"], "call")
        self.assertEqual(result["candidate_error_destructor"], "jmp")
        self.assertGreater(result["control_bytes"], 348)
        self.assertFalse(result["identity_credit"])
        self.assertEqual(result["canonical_window_id"], "node115-fp-abci-root-leaf-drop-41d4490")
        self.assertFalse(result["alternate_window_registered"])

    def test_target_rejects_truncation_and_tail_jump(self):
        record = verify.record
        target = record.Target()
        body = target.body(record.START)
        offset = 0x41D456E - record.START
        self.assertEqual(body[offset:offset + 5].hex(), "e87d2affff")
        # Keep the destination intact and change only the transfer of control.
        tail = body[:offset] + b"\xe9" + body[offset + 1:]
        for damaged, reason in ((body[:-1], "target drop extent"), (tail, "target must call")):
            with (
                self.subTest(reason=reason),
                patch.object(record, "Target", return_value=target),
                patch.object(target, "body", return_value=damaged),
                self.assertRaisesRegex(ValueError, reason),
            ):
                record.native_analysis()

    def test_rebuilt_std_candidate_requires_tail_jump(self):
        record = verify.record
        candidate = json.loads((PACKET / "records.json").read_bytes())["candidate"]
        edge = candidate["error_destructor"]
        body = (PACKET / "bodies.bin").read_bytes()[:candidate["source_length"]]
        symbols = [{"address": int(edge["destination"], 16), "name": name} for name in edge["symbols"]]
        build = dict(body=body, symbol=candidate["symbol"], defined_symbols=symbols)
        self.assertEqual(record.candidate_analysis(build), (candidate["disassembly"], edge))
        offset = edge["instruction"]["offset"]
        self.assertEqual(body[offset:offset + 5].hex(), "e93cfeffff")
        build["body"] = body[:offset] + b"\xe8" + body[offset + 1:]
        with self.assertRaisesRegex(ValueError, "candidate must tail-jump"):
            record.candidate_analysis(build)
        with self.assertRaisesRegex(ValueError, "expected one candidate"):
            record.candidate_analysis({**build, "body": body, "defined_symbols": []})


if __name__ == "__main__":
    unittest.main()
