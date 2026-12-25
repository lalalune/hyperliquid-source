import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location(
    "register_census_delta", ROOT / "tools/register_census_delta.py")
register_census_delta = importlib.util.module_from_spec(spec)
spec.loader.exec_module(register_census_delta)


class RegisterCensusDeltaPacketPathTests(unittest.TestCase):
    def test_packet_outside_repository_registers_without_crashing(self):
        # An absolute packet path outside the repository is accepted input:
        # the registry write succeeds, so register() must report success
        # instead of raising ValueError from the display path afterwards.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            root = td / "repo"
            packet = td / "elsewhere" / "mypacket"
            (root / "research").mkdir(parents=True)
            packet.mkdir(parents=True)
            registry = root / "research/byte-windows.json"
            registry.write_text(json.dumps({"windows": [], "evidence_sha256": {}}))
            (packet / "census.py").write_text(
                "WINDOW_PREFIX = 'mypacket-'\n"
                "def build_delta(records, bodies_sha, census_sha):\n"
                "    return {'windows': [{'id': 'mypacket-10', 'target': 'node115',"
                " 'start': 16, 'end': 32}], 'evidence_sha256': {}}\n")
            (packet / "census.json").write_text('{"records": []}')
            (packet / "bodies.bin").write_bytes(b"x")
            old_root = register_census_delta.ROOT
            register_census_delta.ROOT = root
            try:
                register_census_delta.register(packet)
            finally:
                register_census_delta.ROOT = old_root
            rows = json.loads(registry.read_text())["windows"]
            self.assertEqual([row["id"] for row in rows], ["mypacket-10"])


if __name__ == "__main__":
    unittest.main()
