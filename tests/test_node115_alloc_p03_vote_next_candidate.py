"""Check the same-extent candidate for node 0x26707f0 / 0x364fda0 (vote DedupSortedIter::next) and its shard."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-p03-vote-next-candidate"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("alloc_p03_vote_next_" + name, PACKET / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compare, register = load("compare"), load("register")


class AllocP03VoteNextCandidate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "records.json").read_text())
        cls.body = (PACKET / "candidate.bin").read_bytes()
        read, _ = compare.node_reader()
        cls.read = staticmethod(read)
        cls.relocs = [(r["offset"], r["type"], r["addend"]) for r in cls.report["records"][0]["relocations"]]

    def test_stored_comparison_replays(self):
        self.assertEqual(compare.compare(self.body, self.relocs, self.read), self.report["records"])

    def test_candidate_is_not_claimed_identical(self):
        for r in self.report["records"]:
            self.assertFalse(r["relocation_qualified"])
            self.assertEqual(r["bytes_differing_outside_relocations"], 26)
            self.assertEqual(r["bytes_outside_relocations"], 6808)

    def test_one_changed_byte_is_counted(self):
        masked = {i for o, _, _ in self.relocs for i in range(o, o + 4)}
        at = next(i for i in range(len(self.body)) if i not in masked)
        changed = self.body[:at] + bytes([self.body[at] ^ 1]) + self.body[at + 1:]
        for r in compare.compare(changed, self.relocs, self.read):
            self.assertEqual(r["bytes_differing_outside_relocations"], 27)

    def test_callers(self):
        for start, site in compare.CALLERS.items():
            self.assertTrue(compare.direct_call(self.read, site, start))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-alloc-p03-vote-next-candidate/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'candidate.bin', 'compare.py', 'offline.log', 'probe/pr/Cargo.lock', 'probe/pr/Cargo.toml', 'probe/pr/rust-toolchain.toml', 'probe/pr/src/lib.rs', 'probe/vo/Cargo.toml', 'probe/vo/src/lib.rs', 'records.json', 'refresh.py', 'register.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_the_shard_is_current(self):
        rows = {w["id"]: w for w in load_registry(ROOT)["windows"]}
        for row in register.windows(ROOT):
            self.assertIn("unmatched same-extent candidate", row["label"])
            self.assertEqual(rows[row["id"]], row)


if __name__ == "__main__":
    unittest.main()
