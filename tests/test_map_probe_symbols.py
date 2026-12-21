"""Exercise full map cleanup replays with an independent rustc crate ID."""
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from map_probe_symbols import portable_packet


class MapProbeSymbols(unittest.TestCase):
    def test_backref_moves_with_crate_id(self):
        a = b'"_RCsabc_3appB5_"'
        b = b'"_RCsabcdef_3appB8_"'
        self.assertEqual(portable_packet(a), portable_packet(b))
        for bad in (b.replace(b'B8_', b'B9_'), b.replace(b'app', b'lib')):
            self.assertNotEqual(portable_packet(a), portable_packet(bad))

    def test_fields_remain_exact(self):
        packet = b'{"symbol":"_RCsabc_3app","offset":37,"kind":2,"addend":-4}'
        for part in (b'37', b'2', b'-4', b'app'):
            self.assertNotEqual(portable_packet(packet), portable_packet(packet.replace(part, b'0')))

    def test_rebuilds(self):
        for slug in ("json-map-row48", "map-drop-table56", "wide-map-iterator"):
            with self.subTest(slug=slug):
                folder = ROOT / "research/work-items" / ("RE-001-i3929-" + slug)
                env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS="-Csymbol-mangling-version=v0\x1f-Cmetadata=other")
                log = subprocess.check_output([sys.executable, str(folder / "verify.py")], cwd=ROOT, env=env)
                self.assertEqual(log, (folder / "offline.log").read_bytes())

import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("map_probe_symbols", _Path(__file__).resolve().parents[1] / "tools" / "map_probe_symbols.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)

class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        reader = TOOL_MOD._Reader("_R")
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                reader.fail(message)
        with self.assertRaisesRegex(ValueError, "invalid v0 probe symbol: checked fact"):
            reader.fail("checked fact")

class OversizedNumberTests(_ut.TestCase):
    def test_oversized_numbers_refuse_cleanly(self):
        # A decimal identifier length past Python's int-conversion
        # limit is a truncated identifier, not a raw conversion crash.
        with self.assertRaisesRegex(
                ValueError, "invalid v0 probe symbol: truncated identifier"):
            TOOL_MOD.portable_name("_RCsabc_" + "9" * 5000 + "app")
        # A backref offset far past the text refuses as a non-node
        # offset without materialising an unbounded integer.
        with self.assertRaisesRegex(
                ValueError, "back-reference to a non-node offset"):
            TOOL_MOD.portable_name("_RCsabc_3appB" + "Z" * 5000 + "_")

    def test_long_discarded_numbers_still_accepted(self):
        # Disambiguators may run past eleven digits and the leading
        # decimal is copied verbatim: saturating the value must not
        # refuse either spelling.
        self.assertEqual(
            TOOL_MOD.portable_name("_RCs" + "a" * 5000 + "_3app"),
            "_RC#3app")
        self.assertEqual(
            TOOL_MOD.portable_name("_R" + "9" * 5000 + "Csabc_3app"),
            "_R" + "9" * 5000 + "C#3app")
        self.assertEqual(
            TOOL_MOD.portable_name("_RCsabc_3appB5_"), "_RC#3appB2_")

if __name__ == "__main__":
    _ut.main()
