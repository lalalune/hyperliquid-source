"""RE-002-i11364-unwind-sweep-abci-list: the 174 verdicts follow from compiled records, and changed records are refused."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-abci-list"
SPEC = importlib.util.spec_from_file_location("unwind_sweep_abci_list_115", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepAbciList115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target, cls.rows = mod.uc.load_target(), mod.compiled()
        cls.body = [line.split("\t") for line in (PACKET / "results.tsv").read_text().splitlines()[1:]]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-abci-list/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'abci_hash_base_crate.rs', 'capture.py', 'compiled.jsonl', 'crates.tsv', 'host/cargo', 'host/ld', 'host/linux-cc', 'host/patch', 'host/rustc', 'host/rustfmt', 'host/rustup', 'host/sed', 'host/taskset', 'offline.log', 'recipes.tsv', 'results.tsv', 'verify.py'])
        listed = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual(set(listed), files - {"MANIFEST.sha256"})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_rows_follow_from_the_compiled_records(self):
        self.assertEqual([r[0] for r in self.body], [f"{s:#x}" for s in sorted(self.rows)])
        for start, result, digest, _, build in self.body:
            row = self.rows[int(start, 16)]
            self.assertEqual((result, digest, build), (*mod.verdict(self.target, int(start, 16), row), row["build"]), start)
        self.assertEqual({r[1] for r in self.body}, {"equal", "padding"})
        self.assertEqual((len(self.body), sum(r[1] == "padding" for r in self.body)), (174, 27))

    def test_the_shared_ledger_takes_the_rows(self):
        merged = mod.registry.import_ledgers(self.target)
        for start, result, *_ in self.body:
            self.assertIn(merged[int(start, 16)]["result"], ("equal", result), start)

    def test_every_build_has_a_recipe(self):
        packets = {line.split("\t")[0] for line in (PACKET / "recipes.tsv").read_text().splitlines()[1:]}
        self.assertEqual(packets, {r[4] for r in self.body})

    def test_changed_records_are_refused(self):
        self.assertEqual(mod.controls(self.target, self.rows), 290)


if __name__ == "__main__":
    unittest.main()
