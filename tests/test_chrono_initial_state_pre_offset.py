"""initial_state `pre` writes must stay inside the PARSED_SIZE record:
an out-of-record write slice-inserts into the bytearray and grows the
state past the record the harness reads back."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import chrono_parse_internal_115 as internal  # noqa: E402
import chrono_rfc2822_parse_115 as rfc2822  # noqa: E402


class InitialStatePreOffsetTests(unittest.TestCase):
    def test_out_of_record_writes_are_refused(self):
        for tool, make in (
                (internal, lambda pre: internal.Case((), b"", pre=pre)),
                (rfc2822, lambda pre: rfc2822.Case(rfc2822.MONTH, b"Jan", pre=pre))):
            for pre in (((tool.PARSED_SIZE, b"12345678"),),
                        ((-8, b"12345678"),),
                        ((tool.PARSED_SIZE - 4, b"12345678"),),
                        ((True, b"x"),)):
                with self.assertRaises(ValueError, msg=(tool.__name__, pre)):
                    tool.initial_state(make(pre))

    def test_in_record_write_still_applies(self):
        for tool, make in (
                (internal, lambda pre: internal.Case((), b"", pre=pre)),
                (rfc2822, lambda pre: rfc2822.Case(rfc2822.MONTH, b"Jan", pre=pre))):
            state = tool.initial_state(
                make(((tool.PARSED_SIZE - 8, b"12345678"),)))
            self.assertEqual(len(state), tool.PARSED_SIZE)
            self.assertEqual(bytes(state[-8:]), b"12345678")


if __name__ == "__main__":
    unittest.main()
