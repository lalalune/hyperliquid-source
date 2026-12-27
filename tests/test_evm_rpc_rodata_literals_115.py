"""RE-011 3922: relocation-free .rodata literal sections of the evm-rpc harness builds."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-rodata-literals"
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-rust-dispatch-rodata"))
from dispatch import scan  # noqa: E402
SHARDS = ["research/data-windows/" + n + "-evm-rpc-literal.json" for n in (
    "dep-rust-core-foundation", "dep-vendored-crates-evm-rpc", "dep-vendored-crates-foundation", "fp-evm-rpc")]


class EvmRpcRodataLiterals(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-rodata-literals/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'offline.log', 'records.json', 'replay.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 5)
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_sections_equal_node_and_shards(self):
        node = scan.Node()
        data = (PACKET / "compiled.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        index = json.loads((ROOT / "research/data-windows.json").read_text())
        rows = {}
        for path in SHARDS:
            self.assertIn(path, index["shards"])
            for r in json.loads((ROOT / path).read_text())["data_windows"]:
                rows[r["address"]] = r
        off = 0
        for r in doc["sections"]:
            a, n = int(r["va"], 16), r["size"]
            body = data[off:off + n]
            self.assertEqual(body, node.read(a, n), r["va"])
            self.assertNotEqual(body, node.read(a + 1, n), r["va"])
            row = rows[a]
            self.assertEqual((row["size"], row["component"], row.get("dependency")), (n, r["component"], r["dependency"]))
            self.assertEqual(row["source"]["offset"], off)
            off += n
        self.assertEqual((len(doc["sections"]), off, len(rows)), (23, 638, 23))
        own = sorted(a for a, r in rows.items() if r["component"] == "evm-rpc" and "dependency" not in r)
        self.assertEqual(own, [0x617e94, 0x617eab, 0x617f2f, 0x617f41, 0x617f57, 0x617f63])


if __name__ == "__main__":
    unittest.main()
