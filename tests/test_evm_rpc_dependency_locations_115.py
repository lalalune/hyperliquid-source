"""RE-011-i3922-evm-rpc-dependency-locations: six dependency source locations read by evm-rpc functions."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-dependency-locations"
SPEC = importlib.util.spec_from_file_location("evm_rpc_dependency_locations", PACKET / "locations.py")
locations = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(locations)


class EvmRpcDependencyLocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = locations.Node()
        cls.rows = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = (PACKET / "probe.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-dependency-locations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/hl/z_vendor/axum-core/src/body.rs', 'probe-src/hl/z_vendor/axum/src/handler/mod.rs', 'probe-src/hl/z_vendor/jsonrpsee-core/src/server/rpc_module.rs', 'probe-src/rpcdeploc/Cargo.toml', 'probe-src/rpcdeploc/src/lib.rs', 'probe-src/z_forks/reth-rpc-eth-types/src/fee_history.rs', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_equal_the_node(self):
        locations.verify()
        self.assertEqual(len(self.rows), 6)
        for r in self.rows:
            body, target = self.blob[r["source_offset"]:r["source_offset"] + 24], self.node.read(int(r["address"], 16), 24)
            self.assertEqual(body, target)
            size, line, column = struct.unpack("<QII", body[8:])
            self.assertNotEqual(struct.pack("<QQII", 0, size, column, line), target)

    def test_probe_source_places_calls(self):
        for r in self.rows:
            text = locations.local(PACKET / "probe-src", r["file"]).read_text().splitlines()[r["line"] - 1]
            self.assertTrue(text[r["column"] - 1:].startswith(locations.CALL), r["address"])

    def test_data_windows(self):
        shard = json.loads((ROOT / locations.SHARD).read_text())["data_windows"]
        self.assertEqual([(w["address"], w["size"], w["component"], w["dependency"]) for w in shard],
                         [(int(r["address"], 16), 24, "evm-rpc", "vendored-crates") for r in self.rows])


if __name__ == "__main__":
    unittest.main()
