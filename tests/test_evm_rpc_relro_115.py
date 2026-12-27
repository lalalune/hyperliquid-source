"""RE-011 3922: .data.rel.ro input sections of the evm-rpc harness builds (RE-011-i3922-evm-rpc-relro)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-relro"
SPEC = importlib.util.spec_from_file_location("evm_rpc_relro", PACKET / "relro.py")
relro = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(relro)
SHARDS = ["research/data-windows/" + n + "-evm-rpc-relro.json" for n in (
    "dep-rust-alloc-foundation", "dep-rust-core-foundation", "dep-rust-std-foundation",
    "dep-vendored-crates-evm-rpc", "dep-vendored-crates-foundation", "fp-evm-rpc")]


class EvmRpcRelro(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-relro/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'relro.bin', 'relro.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 5)
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify_against_node(self):
        self.assertEqual(relro.verify(), (178, 8384))

    def test_shards_and_owners(self):
        index = json.loads((ROOT / "research/data-windows.json").read_text())
        rows = []
        for path in SHARDS:
            self.assertIn(path, index["shards"])
            rows += json.loads((ROOT / path).read_text())["data_windows"]
        self.assertEqual(len(rows), 178)
        own = [r for r in rows if r["component"] == "evm-rpc" and "dependency" not in r]
        self.assertEqual(sorted(r["address"] for r in own),
                         [0x64249d0, 0x6424ad0, 0x64254b0, 0x6425e30, 0x6425f30, 0x6426610])
        self.assertTrue(all(r["evidence"] == relro.REPORT for r in rows))

    def test_mutated_byte_is_refused(self):
        data = bytearray((PACKET / "relro.bin").read_bytes())
        doc = json.loads((PACKET / "records.json").read_text())
        first = doc["sections"][0]
        slots = {s["offset"] + i for s in first["slots"] for i in range(8)}
        k = next(i for i in range(first["size"]) if i not in slots)
        node = relro.scan.Node()
        a = int(first["va"], 16)
        self.assertEqual(bytes(data[k:k + 1]), node.read(a + k, 1))
        data[k] ^= 1
        self.assertNotEqual(bytes(data[:first["size"]]), node.read(a, first["size"]))


if __name__ == "__main__":
    unittest.main()
