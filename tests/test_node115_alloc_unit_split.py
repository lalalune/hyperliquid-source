import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-001-node115-alloc-unit-split"


def run(*args):
    return subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)


class AllocUnitSplit(unittest.TestCase):
    def test_stored_bodies_still_equal_the_node(self):
        out = run(ITEM / "rebuild.py")
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        totals = json.loads(out.stdout.strip().splitlines()[-1])
        report = json.loads((ITEM / "records.json").read_text())["totals"]
        self.assertEqual((totals["windows"], totals["bytes"]), (report["windows"], report["bytes"]))

    def test_programs_are_generated_from_jobs(self):
        out = run(ITEM / "gen.py", "--check")
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])

    def test_shard_matches_records(self):
        out = run(ITEM / "register.py")
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])

    def test_a_flipped_body_byte_is_rejected(self):
        sys.path.insert(0, str(ITEM))
        import importlib.util
        spec = importlib.util.spec_from_file_location("unit_split", ITEM / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        report = json.loads((ITEM / "records.json").read_text())
        blob = (ITEM / "bodies.bin").read_bytes()
        record = report["records"][0]
        f = report["functions"][record["function"]]
        code = bytearray(blob[f["source_offset"]:f["source_offset"] + f["length"]])
        masked = {i for r in f["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        at = next(i for i in range(len(code)) if i not in masked)
        code[at] ^= 0xFF
        target = mod.insert.Target()
        with self.assertRaises(ValueError):
            mod.compare(target, record["start"], bytes(code), f["relocations"], bytes.fromhex(f["exception_table"]))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-alloc-unit-split/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'gen.py', 'jobs.json', 'names.json', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/amn.rs', 'src/bin/amo.rs', 'src/bin/an.rs', 'src/bin/ao.rs', 'src/bin/mn.rs', 'src/bin/mo.rs', 'src/bin/wmn.rs', 'src/bin/wmo.rs', 'src/bin/wn.rs', 'src/bin/wo.rs', 'src/common.rs', 'units.py'])
        for line in (ITEM / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
