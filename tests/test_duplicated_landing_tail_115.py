"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class DuplicatedLandingTail(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-duplicated-landing-tail"
        # verify.py unwinds one replacement of a row it registered. The RE-002-i11390-rust-core-relocations-wave3
        # fill later replaced the successor's row and kept it whole as prior_candidate, so give verify.py the
        # registry rows as they were before the dependency fills (tests/replaced_rows.unfilled); nothing else changes.
        wrapper = (
            "import runpy, sys\n"
            f"sys.path[:0] = [{str(root / 'tools')!r}, {str(root / 'tests')!r}]\n"
            "import byte_progress\n"
            "from replaced_rows import DEPENDENCY_WAVES, unfilled\n"
            "load = byte_progress.load_registry\n"
            "def load_registry(*args, **kwargs):\n"
            "    db = load(*args, **kwargs)\n"
            "    db['windows'] = [unfilled(w, DEPENDENCY_WAVES) for w in db['windows']]\n"
            "    return db\n"
            "byte_progress.load_registry = load_registry\n"
            f"sys.argv = [{str(packet / 'verify.py')!r}]\n"
            f"runpy.run_path({str(packet / 'verify.py')!r}, run_name='__main__')\n"
        )
        log = subprocess.check_output([sys.executable, "-B", "-c", wrapper], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a5b750 7 0x5a5b3b0 0x64e7208 0x5a5b3b0 0x64e7208 0x5a51a80 0x5a41a80 0x64e7208 0x5a51a80 0x64e7208 0x5a51a80 0x63f0a50 0x64df4c0',
            b'registered 1 0 0 unmatched extent 292 304',
        ])
