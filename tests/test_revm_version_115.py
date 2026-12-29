import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3918-revm-version"
TARGET = ROOT / "artifacts/node/115/hl-node"


class RevmVersion115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'crates.sha256', 'excerpts.tsv', 'offline.log', 'revm-deps.json', 'score.py', 'sets.json'])
        listed = dict(reversed(line.split("  ")) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_sets_follow_the_published_dependencies(self):
        sets = json.loads((PACKET / "sets.json").read_text())
        deps = json.loads((PACKET / "revm-deps.json").read_text())
        for name, crates in sets.items():
            for crate, release in crates.items():
                self.assertEqual(deps[name][crate], "^" + release, (name, crate))

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "target binary is not present")
    def test_only_41_fits_every_position(self):
        spec = importlib.util.spec_from_file_location("revm_version_115", PACKET / "score.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        pos, result = mod.rescore()
        self.assertEqual(sum(map(len, pos.values())), 125)
        total = lambda per: (sum(v["agree"] for v in per.values()), sum(v["positions"] for v in per.values()))
        self.assertEqual(total(result["revm 41.0.0"]), (125, 125))
        self.assertEqual(total(result["revm 40.0.3"]), (109, 125))
        old = result["revm 40.0.3"]
        self.assertEqual({d: v["agree"] for d, v in old.items() if v["disagree"]},
                         {"revm-bytecode": 2, "revm-context-interface": 48, "revm-interpreter": 27})

    def test_control_a_shifted_column_is_rejected(self):
        spec = importlib.util.spec_from_file_location("versions115", ROOT / "research/work-items/RE-002-node115-data-objects/versions.py")
        import sys
        sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-data-objects"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        line = "state.get_mut(&address).unwrap().mark_cold();"
        self.assertTrue(mod.token_starts("    " + line, 5))
        self.assertFalse(mod.token_starts("    " + line, 6))


if __name__ == "__main__":
    unittest.main()
