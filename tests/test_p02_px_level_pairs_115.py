"""Replay of the RE-008-node115-p02-px-level-pairs packet."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-p02-px-level-pairs"


def load():
    spec = importlib.util.spec_from_file_location("p02_px_level_pairs_115", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class P02PxLevelPairs(unittest.TestCase):
    def test_windows(self):
        doc = load().verify()
        self.assertEqual((doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"]), (12, 20994, 19722))
        self.assertEqual(sorted(w["end"] - w["start"] for w in doc["windows"]), [551] * 6 + [2948] * 6)
        self.assertEqual({(w["component"], w["dependency"]) for w in doc["windows"]}, {("foundation", "vendored-crates")})

    def test_a_shifted_operand_does_not_name_the_record(self):
        mod = load()
        target = mod.shared.Target()
        doc = mod.json.loads((PACKET / "census.json").read_text())
        for w in doc["windows"]:
            addend = {r["offset"]: r["addend"] for r in w["relocations"]}
            for off, want in w["texts"]:
                at = w["start"] + off - addend[off] + mod.struct.unpack("<i", target.read(w["start"] + off, 4))[0]
                for shift in (-16, 8, 16):
                    self.assertNotEqual(mod.target_pair(target, at + shift), want.encode())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-p02-px-level-pairs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/mine.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/l2/Cargo.toml', 'harness/l2/src/lib.rs', 'harness/l3/Cargo.toml', 'harness/l3/src/lib.rs', 'harness/l4/Cargo.toml', 'harness/l4/src/lib.rs', 'harness/m/Cargo.toml', 'harness/m/src/lib.rs', 'harness/m/src/map.rs', 'harness/m/src/read.rs', 'harness/m2/Cargo.toml', 'harness/m2/src/lib.rs', 'harness/m2/src/map.rs', 'harness/m2/src/prealloc.rs', 'harness/m2/src/read.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
