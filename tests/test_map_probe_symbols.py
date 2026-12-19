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
