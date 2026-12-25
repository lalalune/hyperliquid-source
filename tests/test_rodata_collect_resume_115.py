"""builds.tsv resume must not reuse a row for a different packet, and the
work/ sweep must not capture the previous packet's objects.

Rows were keyed by position k only: inserting a builds.json entry
shifted every later packet onto the previous packet's row and objects.
The work/ sweep used mtime >= began-1 over the persistent worktree.
"""
import importlib.util
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3928-staking-rodata-literals"
ELF = b"\x7fELF" + bytes(12) + b"\x01\x00\x3e\x00"


def load():
    stub = types.ModuleType("compare")
    stub.objects = lambda d: []
    stub.archive = lambda r: []
    sys.modules["compare"] = stub
    builds = PACKET.with_name("RE-002-i11364-staking-unwind-115") / "capture/builds.json"
    if not builds.exists():
        builds.parent.mkdir(parents=True, exist_ok=True)
        builds.write_text("{}")
    spec = importlib.util.spec_from_file_location("rodata_collect", PACKET / "collect.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.compare = stub
    return mod


class ResumeKeyTest(unittest.TestCase):
    def test_shifted_row_rebuilds_and_stale_excluded(self):
        mod = load()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            tree, out = tmp / "tree", tmp / "out"
            stale = tree / "work" / "stale.o"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(ELF + b"stale")
            out.mkdir()
            (out / "builds.tsv").write_text("1\toldpkt\t5\texit 0\n")
            mod.BUILDS = {"newpkt": [["sh", "-c",
                                       "printf '\\177ELFfresh' > work/fresh.o"]]}
            argv = sys.argv
            sys.argv = ["collect.py", str(tree), str(out)]
            try:
                mod.main()
            finally:
                sys.argv = argv
            rows = (out / "builds.tsv").read_text()
            self.assertIn("newpkt", rows)
            deps = out / "b101" / "x86_64-unknown-linux-gnu/release/deps"
            got = [p.read_bytes() for p in sorted(deps.glob("*.o"))]
            self.assertEqual(got, [b"\x7fELFfresh"])


if __name__ == "__main__":
    unittest.main()
