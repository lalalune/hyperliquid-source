import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-001-node115-upper-l1map-row-drops"
OPS = ROOT / "research/work-items/RE-001-node115-alt-l1map-ops"


class UpperL1MapRowDrops(unittest.TestCase):
    def test_stored_bodies_still_equal_the_node(self):
        out = subprocess.run([sys.executable, "-B", str(ITEM / "rebuild.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        totals = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual((totals["windows"], totals["bytes"]), (59, 26559))

    def test_shard_matches_records(self):
        out = subprocess.run([sys.executable, "-B", str(ITEM / "register.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])

    def test_upper_half_and_disjoint_from_ops_packet(self):  # the ops packet records no start of this packet
        sys.path.insert(0, str(ROOT / "tools"))
        from elftools.elf.elffile import ELFFile
        with open(ROOT / "artifacts/node/115/hl-node", "rb") as handle:
            text = ELFFile(handle).get_section_by_name(".text")
            mid = text["sh_addr"] + text["sh_size"] // 2
        mine = json.loads((ITEM / "records.json").read_text())["records"]
        ops = {r["start"] for r in json.loads((OPS / "records.json").read_text())["records"]}
        self.assertTrue(all(r["start"] >= mid for r in mine))
        self.assertFalse({r["start"] for r in mine} & ops)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-upper-l1map-row-drops/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'callees.py', 'census.py', 'gen_sweep.py', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/l1map_operations_rows.rs', 'src/bin/l1map_operations_sweep00.rs', 'src/bin/l1map_operations_sweep01.rs', 'src/bin/l1map_operations_sweep02.rs', 'src/bin/l1map_operations_sweep03.rs', 'src/bin/l1map_operations_sweep04.rs', 'src/bin/l1map_operations_sweep05.rs', 'src/bin/l1map_operations_sweep06.rs', 'src/bin/l1map_operations_sweep07.rs', 'src/bin/l1map_operations_sweep08.rs', 'src/bin/l1map_operations_sweep09.rs', 'src/bin/l1map_operations_sweep10.rs', 'src/bin/l1map_operations_sweep11.rs', 'src/bin/l1map_operations_sweep12.rs', 'src/bin/l1map_operations_sweep13.rs', 'src/bin/l1map_operations_sweep14.rs', 'src/bin/l1map_operations_sweep15.rs', 'src/bin/l1map_operations_sweep16.rs', 'src/bin/l1map_operations_sweep17.rs', 'src/bin/l1map_operations_sweep18.rs', 'src/bin/l1map_operations_sweep19.rs', 'src/bin/l1map_operations_sweep20.rs', 'src/bin/l1map_operations_sweep21.rs', 'src/bin/l1map_operations_sweep22.rs', 'src/bin/l1map_operations_sweep23.rs', 'src/bin/l1map_operations_sweep24.rs', 'src/bin/l1map_operations_sweep25.rs', 'src/bin/l1map_operations_sweep26.rs', 'src/bin/l1map_operations_sweep27.rs', 'src/bin/l1map_operations_sweep28.rs', 'src/bin/l1map_operations_sweep29.rs', 'src/bin/l1map_operations_sweep30.rs', 'src/bin/l1map_operations_sweep31.rs', 'src/bin/l1map_operations_sweep32.rs', 'src/bin/l1map_operations_sweep33.rs', 'src/bin/l1map_operations_sweep34.rs', 'src/bin/l1map_operations_sweep35.rs', 'src/bin/l1map_operations_sweep36.rs', 'src/bin/l1map_operations_sweep37.rs', 'src/bin/l1map_operations_sweep38.rs', 'src/bin/l1map_operations_sweep39.rs', 'src/bin/l1map_operations_sweep40.rs', 'src/bin/l1map_operations_sweep41.rs', 'src/bin/l1map_operations_sweep42.rs', 'src/bin/l1map_operations_sweep43.rs', 'src/bin/l1map_operations_sweep44.rs', 'src/bin/l1map_operations_sweep45.rs', 'src/bin/l1map_operations_sweep46.rs', 'src/bin/l1map_operations_sweep47.rs', 'src/bin/l1map_operations_sweep48.rs', 'src/bin/l1map_operations_sweep49.rs', 'src/bin/l1map_operations_sweep50.rs', 'src/bin/l1map_operations_sweep51.rs', 'src/bin/l1map_operations_sweep52.rs', 'src/bin/l1map_operations_sweep53.rs', 'src/bin/l1map_operations_sweep54.rs', 'src/bin/l1map_operations_sweep55.rs', 'src/bin/l1map_operations_sweep56.rs', 'src/bin/l1map_operations_sweep57.rs', 'src/bin/l1map_operations_sweep58.rs', 'src/bin/l1map_operations_sweep59.rs', 'src/bin/l1map_operations_sweep60.rs', 'src/bin/l1map_operations_sweep61.rs', 'src/bin/l1map_operations_sweep62.rs', 'src/bin/l1map_operations_sweep63.rs', 'src/bin/l1map_operations_sweep64.rs', 'src/bin/l1map_operations_sweep65.rs', 'src/bin/l1map_operations_sweep66.rs', 'src/bin/l1map_operations_sweep67.rs', 'src/bin/l1map_operations_sweep68.rs', 'src/bin/l1map_operations_sweep69.rs', 'src/bin/l1map_operations_sweep70.rs', 'src/bin/l1map_operations_sweep71.rs', 'src/bin/l1map_operations_sweep72.rs', 'src/bin/l1map_operations_sweep73.rs'])
        import hashlib
        for line in (ITEM / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
