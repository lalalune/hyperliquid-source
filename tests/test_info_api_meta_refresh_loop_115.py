"""Checks for the partial meta refresh loop packet (0x2a6a7e0, node 115). No build, no node execution."""
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-015-node115-info-api-meta-refresh-loop"


class MetaRefreshLoopPacket(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (HERE / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/info_server/Cargo.toml', 'harness/info_server/src/abci_state_info_handler.rs', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/myinner/Cargo.toml', 'harness/myinner/src/lib.rs', 'offline.log', 'reproduce.sh', 'variants.py'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest, name)

    def test_store_call_on_line_838(self):
        lines = (HERE / "harness/info_server/src/abci_state_info_handler.rs").read_text().splitlines()
        self.assertIn("state.slot.store(Arc::new(outcome_meta(&api).await));", lines[837])

    def test_logged_counts(self):
        log = (HERE / "offline.log").read_text()
        self.assertIn("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", log)
        expected = {"final": 17, "query_before_sleep": 51, "arc_new_inside_store": 26,
                    "scope_inline_never": 21, "nounwind_drops": 28, "async_fn": 72,
                    "impl_future_query": 17, "match_sleep": 17, "cgu256": 20, "diag_no_branch_fold": 9}
        blocks = log.split("== ")[1:]
        got = {b.split()[0]: int(b.split("diff=")[1].split()[0]) for b in blocks}
        self.assertEqual(got, expected)
        self.assertIn("192 191 diff=17", log)

    def test_variants_apply(self):
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(HERE))
        try:
            import variants
        finally:
            sys.path.pop(0)
        for name in variants.VARIANTS:
            with tempfile.TemporaryDirectory() as tmp:
                shutil.copytree(HERE / "harness", Path(tmp, "h"))
                subprocess.run([sys.executable, str(HERE / "variants.py"), str(Path(tmp, "h")), name], check=True)


if __name__ == "__main__":
    unittest.main()
